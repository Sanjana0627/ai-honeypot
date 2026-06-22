import os
import time
import json
import requests
from dotenv import load_dotenv

load_dotenv()

LOG_FILE = os.path.expanduser("~/cowrie/var/log/cowrie/cowrie.json")
API_URL = os.getenv("API_URL", "http://localhost:8000/api/session")

# Session aggregator — groups events by session ID
sessions = {}
SESSION_TIMEOUT = 30  # seconds of inactivity before sending session

def process_event(event):
    sid = event.get("session", "unknown")
    eventid = event.get("eventid", "")

    if sid not in sessions:
        sessions[sid] = {
            "session_id": sid,
            "src_ip": event.get("src_ip", "0.0.0.0"),
            "commands": [],
            "login_attempts": 0,
            "duration": 0.0,
            "last_seen": time.time()
        }

    sessions[sid]["last_seen"] = time.time()

    if eventid == "cowrie.command.input":
        cmd = event.get("input", "").strip()
        if cmd:
            sessions[sid]["commands"].append(cmd)

    elif eventid in ["cowrie.login.failed", "cowrie.login.success"]:
        sessions[sid]["login_attempts"] += 1

    elif eventid == "cowrie.session.closed":
        sessions[sid]["duration"] = event.get("duration", 0.0)
        # Send immediately on session close
        send_session(sid)

def send_session(sid):
    session = sessions.get(sid)
    if not session:
        return
    if not session["commands"] and session["login_attempts"] == 0:
        del sessions[sid]
        return

    try:
        print(f"\n[Forwarder] Sending session {sid} ({len(session['commands'])} commands) to API...")
        r = requests.post(API_URL, json=session, timeout=60)
        if r.status_code == 200:
            print(f"[Forwarder] ✅ Profile generated for {session['src_ip']}")
        else:
            print(f"[Forwarder] ⚠️ API returned {r.status_code}: {r.text[:200]}")
    except Exception as e:
        print(f"[Forwarder] ❌ Error sending session: {e}")
    finally:
        if sid in sessions:
            del sessions[sid]

def check_timeouts():
    now = time.time()
    timed_out = [
        sid for sid, s in sessions.items()
        if now - s["last_seen"] > SESSION_TIMEOUT and s["commands"]
    ]
    for sid in timed_out:
        print(f"[Forwarder] Session {sid} timed out — sending...")
        send_session(sid)

def follow_log(file_path):
    print(f"[Forwarder] Watching: {file_path}")
    print(f"[Forwarder] Sending sessions to: {API_URL}")
    with open(file_path, "r") as f:
        f.seek(0, 2)
        last_timeout_check = time.time()
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                if time.time() - last_timeout_check > 10:
                    check_timeouts()
                    last_timeout_check = time.time()
                continue
            line = line.strip()
            if line:
                try:
                    event = json.loads(line)
                    process_event(event)
                except json.JSONDecodeError:
                    pass

if __name__ == "__main__":
    print("[Forwarder] Starting log forwarder...")
    while not os.path.exists(LOG_FILE):
        print(f"[Forwarder] Waiting for log file at {LOG_FILE}...")
        time.sleep(5)
    follow_log(LOG_FILE)

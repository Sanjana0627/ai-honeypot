import os
from openai import OpenAI
from dotenv import load_dotenv

load_dotenv()

ENDPOINT = "https://sanjanabadam062702-0680-resource.services.ai.azure.com/openai/v1"
KEY = os.getenv("AZURE_OPENAI_KEY")
DEPLOYMENT = os.getenv("AZURE_OPENAI_DEPLOYMENT", "gpt-4o")

client = OpenAI(
    base_url=ENDPOINT,
    api_key=KEY
)

def generate_profile(
    ip_data: dict,
    skill_data: dict,
    label_counts: dict,
    mitre_techniques: list,
    commands: list,
    session_id: str
) -> dict:

    mitre_str = "\n".join([f"- {t['id']}: {t['name']} ({t['tactic']})" for t in mitre_techniques])
    cmd_str = "\n".join(commands[:10])
    label_str = "\n".join([f"- {k}: {v}" for k, v in label_counts.items()])

    prompt = f"""
You are a cybersecurity analyst reviewing a honeypot attack session.
Based on the data below, generate a concise attacker profile.

SESSION ID: {session_id}
IP: {ip_data.get('ip')}
COUNTRY: {ip_data.get('country')}
ISP: {ip_data.get('isp')}
TOR/VPN: {ip_data.get('is_tor') or ip_data.get('is_vpn')}
ABUSE SCORE: {ip_data.get('abuse_score')}/100

SKILL LEVEL: {skill_data.get('skill_level')}
RISK SCORE: {skill_data.get('risk_score')}/10

COMMAND CATEGORIES:
{label_str}

SAMPLE COMMANDS:
{cmd_str}

MITRE ATT&CK TECHNIQUES:
{mitre_str}

Write a 3-4 sentence analyst summary covering:
1. What the attacker was trying to do
2. Their likely skill level and methodology
3. The biggest threat they posed
4. Likely motivation (credential harvesting, cryptomining, botnet, espionage etc.)

Be concise and professional. No bullet points in the summary.
"""

    try:
        response = client.chat.completions.create(
            model=DEPLOYMENT,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=300,
            temperature=0.4
        )
        summary = response.choices[0].message.content.strip()
    except Exception as e:
        summary = f"Profile generation failed: {e}"

    # Build full profile card
    profile = {
        "session_id": session_id,
        "ip": ip_data.get("ip"),
        "country": ip_data.get("country", "Unknown"),
        "isp": ip_data.get("isp", "Unknown"),
        "is_tor": ip_data.get("is_tor", False),
        "is_vpn": ip_data.get("is_vpn", False),
        "abuse_score": ip_data.get("abuse_score", 0),
        "skill_level": skill_data.get("skill_level"),
        "risk_score": skill_data.get("risk_score"),
        "label_counts": label_counts,
        "mitre_techniques": mitre_techniques,
        "ai_summary": summary,
        "risk_level": (
            "CRITICAL" if skill_data.get("risk_score", 0) >= 8 else
            "HIGH"     if skill_data.get("risk_score", 0) >= 6 else
            "MEDIUM"   if skill_data.get("risk_score", 0) >= 4 else
            "LOW"
        )
    }

    return profile


def print_profile_card(profile: dict):
    print("\n" + "="*50)
    print(f"  ATTACKER PROFILE — {profile['session_id']}")
    print("="*50)
    print(f"  IP Address   : {profile['ip']}")
    print(f"  Country      : {profile['country']}")
    print(f"  ISP          : {profile['isp']}")
    print(f"  TOR/VPN      : {profile['is_tor'] or profile['is_vpn']}")
    print(f"  Abuse Score  : {profile['abuse_score']}/100")
    print("-"*50)
    print(f"  Skill Level  : {profile['skill_level']}")
    print(f"  Risk Score   : {profile['risk_score']}/10  [{profile['risk_level']}]")
    print("-"*50)
    print("  Command Categories:")
    for k, v in profile["label_counts"].items():
        print(f"    {k}: {v}")
    print("-"*50)
    print("  MITRE ATT&CK:")
    for t in profile["mitre_techniques"]:
        print(f"    {t['id']} — {t['name']}")
    print("-"*50)
    print("  AI Summary:")
    print(f"  {profile['ai_summary']}")
    print("="*50)

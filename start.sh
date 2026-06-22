#!/bin/bash

# ─── AI Honeypot Startup Script ───────────────────────────────────────────────
# Starts all services: FastAPI, React, ngrok
# On VM: start Cowrie + log forwarder manually
# Usage: ./start.sh

set -e

PROJECT_DIR="$HOME/ai-honeypot"
COWRIE_DIR="$HOME/cowrie"
VM_IP="52.237.83.88"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${CYAN}"
echo "  ╔══════════════════════════════════════╗"
echo "  ║   🍯 AI Honeypot — Starting Up...   ║"
echo "  ╚══════════════════════════════════════╝"
echo -e "${NC}"

# ─── Kill any existing processes ──────────────────────────────────────────────
echo -e "${YELLOW}[*] Cleaning up old processes...${NC}"
pkill -f "uvicorn" 2>/dev/null || true
pkill -f "react-scripts" 2>/dev/null || true
pkill -f "ngrok" 2>/dev/null || true
sleep 1

# ─── Start FastAPI Backend ────────────────────────────────────────────────────
echo -e "${YELLOW}[*] Starting FastAPI backend...${NC}"
cd "$PROJECT_DIR"
source venv/bin/activate
nohup python -m backend.main > /tmp/fastapi.log 2>&1 &
FASTAPI_PID=$!
echo -e "${GREEN}[✓] FastAPI started (PID: $FASTAPI_PID)${NC}"
sleep 2

# ─── Start ngrok ──────────────────────────────────────────────────────────────
echo -e "${YELLOW}[*] Starting ngrok tunnel...${NC}"
nohup ngrok http 8000 > /tmp/ngrok.log 2>&1 &
NGROK_PID=$!
sleep 3

# Get ngrok public URL
NGROK_URL=$(curl -s http://localhost:4040/api/tunnels | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    tunnels = data.get('tunnels', [])
    if tunnels:
        print(tunnels[0]['public_url'])
except:
    print('ERROR')
")

if [ "$NGROK_URL" = "ERROR" ] || [ -z "$NGROK_URL" ]; then
    echo -e "${RED}[!] ngrok failed to start. Check your authtoken.${NC}"
else
    echo -e "${GREEN}[✓] ngrok tunnel: $NGROK_URL${NC}"
fi

# ─── Start React Dashboard ────────────────────────────────────────────────────
echo -e "${YELLOW}[*] Starting React dashboard...${NC}"
cd "$PROJECT_DIR/frontend/dashboard"
nohup npm start > /tmp/react.log 2>&1 &
REACT_PID=$!
echo -e "${GREEN}[✓] React dashboard started (PID: $REACT_PID)${NC}"

# ─── Print Instructions ───────────────────────────────────────────────────────
echo ""
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}  ✅ All local services started!${NC}"
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  📊 Dashboard    : ${GREEN}http://localhost:3000${NC}"
echo -e "  🔌 API          : ${GREEN}http://localhost:8000${NC}"
echo -e "  🌐 ngrok URL    : ${GREEN}$NGROK_URL${NC}"
echo ""
echo -e "${YELLOW}━━━━ NOW START THE VM SERVICES ━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  SSH into VM and run:"
echo -e "${CYAN}  ssh azureuser@$VM_IP${NC}"
echo ""
echo -e "  Then on the VM run these 2 commands in separate terminals:"
echo ""
echo -e "  ${GREEN}Terminal A (Cowrie):${NC}"
echo -e "  cd ~/cowrie && source cowrie-env/bin/activate && cowrie-env/bin/cowrie start"
echo ""
echo -e "  ${GREEN}Terminal B (Log Forwarder):${NC}"
echo -e "  API_URL=$NGROK_URL/api/session python3 ~/log_forwarder.py"
echo ""
echo -e "${YELLOW}━━━━ TO SIMULATE AN ATTACK ━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  ssh -p 2222 root@$VM_IP"
echo -e "  (type any password)"
echo ""
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  Logs: tail -f /tmp/fastapi.log"
echo -e "        tail -f /tmp/react.log"
echo -e "        tail -f /tmp/ngrok.log"
echo ""
echo -e "  Stop all: ${RED}./stop.sh${NC}"
echo ""

# Save PIDs
echo "$FASTAPI_PID $NGROK_PID $REACT_PID" > /tmp/honeypot_pids.txt

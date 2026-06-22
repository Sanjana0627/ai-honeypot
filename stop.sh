#!/bin/bash

# ─── AI Honeypot Stop Script ──────────────────────────────────────────────────

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${YELLOW}[*] Stopping all AI Honeypot services...${NC}"

pkill -f "uvicorn" 2>/dev/null && echo -e "${GREEN}[✓] FastAPI stopped${NC}" || true
pkill -f "react-scripts" 2>/dev/null && echo -e "${GREEN}[✓] React stopped${NC}" || true
pkill -f "ngrok" 2>/dev/null && echo -e "${GREEN}[✓] ngrok stopped${NC}" || true

rm -f /tmp/honeypot_pids.txt

echo -e "${GREEN}[✓] All services stopped!${NC}"
echo ""
echo "⚠️  Remember to STOP your Azure VM to save credits!"
echo "   portal.azure.com → Virtual Machines → honeypot-vm → Stop"

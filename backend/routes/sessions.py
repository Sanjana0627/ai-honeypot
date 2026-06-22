from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Optional
import sys, os
sys.path.append(os.path.expanduser("~/ai-honeypot"))

from agent.agent import run_agent
from backend.db.cosmos_client import save_profile

router = APIRouter()

class SessionInput(BaseModel):
    session_id: str
    src_ip: str
    commands: List[str]
    login_attempts: Optional[int] = 0
    duration: Optional[float] = 0.0

@router.post("/session")
async def process_session(session: SessionInput):
    try:
        print(f"[API] Received session {session.session_id} from {session.src_ip}")
        profile = run_agent(session.dict())
        save_profile(profile)
        return {"status": "success", "profile": profile}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

from fastapi import APIRouter, HTTPException
from typing import Optional
import sys, os
sys.path.append(os.path.expanduser("~/ai-honeypot"))

from backend.db.cosmos_client import get_all_profiles, get_profile_by_session, get_stats

router = APIRouter()

@router.get("/profiles")
async def get_profiles(limit: Optional[int] = 50):
    try:
        profiles = get_all_profiles(limit=limit)
        return {"status": "success", "count": len(profiles), "profiles": profiles}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/profiles/{session_id}")
async def get_profile(session_id: str):
    try:
        profile = get_profile_by_session(session_id)
        if not profile:
            raise HTTPException(status_code=404, detail="Profile not found")
        return {"status": "success", "profile": profile}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/stats")
async def get_statistics():
    try:
        stats = get_stats()
        return {"status": "success", "stats": stats}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

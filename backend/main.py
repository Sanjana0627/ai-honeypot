import sys
import os
sys.path.append(os.path.expanduser("~/ai-honeypot"))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from backend.routes.sessions import router as sessions_router
from backend.routes.profiles import router as profiles_router

app = FastAPI(
    title="AI Honeypot API",
    description="Real-time attacker profiling using AI agents",
    version="1.0.0"
)

# Allow React frontend to connect
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)

app.include_router(sessions_router, prefix="/api", tags=["Sessions"])
app.include_router(profiles_router, prefix="/api", tags=["Profiles"])

@app.get("/")
async def root():
    return {
        "message": "AI Honeypot API is running",
        "endpoints": [
            "POST /api/session   - Process a new attack session",
            "GET  /api/profiles  - Get all attacker profiles",
            "GET  /api/profiles/{session_id} - Get specific profile",
            "GET  /api/stats     - Get dashboard statistics"
        ]
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)

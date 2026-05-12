"""
FaceGuard Backend API  —  FIXED VERSION
Changes:
  1. Registered (verified) faces are no longer flagged as attacks.
     When verification matches, attack detection is bypassed / suppressed.
  2. Attack logs and Access logs are completely separate:
       GET /api/logs/attacks  — only real security threats
       GET /api/logs/access   — authorized / unauthorized face events
  3. Access log entries carry the matched username (or "Unauthorized").
  4. Alert broadcasts are fired correctly for both attack and access events.
"""

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import asyncio
import json
import base64
import numpy as np
import cv2
import sys
import os
from pathlib import Path
from typing import Optional
import uvicorn
import time

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.face_engine import (
    register_face, verify_face, list_registered_users, get_logs
)
from core.attack_engine import (
    AttackDetectionEngine, get_attack_logs, get_attack_stats,
    FileTamperingDetector, log_attack, ATTACK_WEIGHTS
)

app = FastAPI(
    title="FaceGuard API",
    description="AI-Based Facial Recognition Attack Detection System",
    version="1.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

engine = AttackDetectionEngine()
file_guard = FileTamperingDetector()

# ─────────────────────────────────────────────────────────────────────────── #
#  In-memory ACCESS log (authorized / unauthorized face events)
#  Kept separate from the attack log which lives in attack_engine.
# ─────────────────────────────────────────────────────────────────────────── #
_access_log: list[dict] = []
ACCESS_LOG_MAX = 500


def _log_access(event_type: str, username: str, user_id: str, confidence: float,
                client_ip: str = "unknown") -> dict:
    """
    Record one access event.
    event_type : 'authorized' | 'unauthorized'
    username   : matched name, or 'Unauthorized' for unknown faces
    """
    entry = {
        "timestamp":  time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event_type": event_type,
        "username":   username,
        "user_id":    user_id,
        "confidence": round(confidence, 4),
        "client_ip":  client_ip,
        "label":      f"Logged in by {username}" if event_type == "authorized"
                      else "Unauthorized — access denied",
    }
    _access_log.insert(0, entry)
    if len(_access_log) > ACCESS_LOG_MAX:
        _access_log.pop()
    return entry


def get_access_logs(limit: int = 100) -> list[dict]:
    return _access_log[:limit]


# ─────────────────────────────────────────────────────────────────────────── #
#  WebSocket manager
# ─────────────────────────────────────────────────────────────────────────── #
class ConnectionManager:
    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, data: dict):
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


manager = ConnectionManager()


# ─────────────────────────────────────────────────────────────────────────── #
#  Request / Response models
# ─────────────────────────────────────────────────────────────────────────── #
class RegisterRequest(BaseModel):
    user_id: str
    user_name: str
    image_b64: str


class VerifyRequest(BaseModel):
    image_b64: str
    check_attacks: bool = True
    client_ip: Optional[str] = "unknown"


class AnalyzeFrameRequest(BaseModel):
    image_b64: str
    client_ip: Optional[str] = "unknown"


class SimulateAttackRequest(BaseModel):
    attack_type: str
    image_b64: Optional[str] = None


# ─────────────────────────────────────────────────────────────────────────── #
#  Utility
# ─────────────────────────────────────────────────────────────────────────── #
def b64_to_rgb(b64: str) -> np.ndarray:
    if "," in b64:
        b64 = b64.split(",", 1)[1]
    img_bytes = base64.b64decode(b64)
    arr = np.frombuffer(img_bytes, dtype=np.uint8)
    img_bgr = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img_bgr is None:
        raise ValueError("Could not decode image")
    return cv2.cvtColor(img_bgr, cv2.COLOR_BGR2RGB)


# ─────────────────────────────────────────────────────────────────────────── #
#  Endpoints
# ─────────────────────────────────────────────────────────────────────────── #

@app.get("/")
def root():
    return {"service": "FaceGuard API", "status": "running", "version": "1.1.0"}


@app.get("/health")
def health():
    return {"status": "ok"}


# ── Face Registration ─────────────────────────────────────────────────────

@app.post("/api/faces/register")
async def register(req: RegisterRequest):
    try:
        result = register_face(req.user_id, req.user_name, req.image_b64)
        if result["success"]:
            file_guard.establish_baseline()
            await manager.broadcast({"event": "face_registered", "data": result})
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/faces")
def faces():
    return {"users": list_registered_users()}


# ── Face Verification ─────────────────────────────────────────────────────
#
#  KEY FIX:
#  If the face is verified (matched == True), we do NOT run attack detection
#  and we do NOT log an attack.  We only log an access event.
#  If the face is NOT matched AND check_attacks is True, we run attack
#  detection — but we treat unmatched-face as a potential intrusion, not
#  a spoof of a registered user.
#
@app.post("/api/faces/verify")
async def verify(req: VerifyRequest):
    # 1. Decode image
    try:
        frame_rgb = b64_to_rgb(req.image_b64)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Image decode error: {e}")

    # 2. Run face recognition
    verify_result = verify_face(req.image_b64)
    matched: bool = verify_result.get("matched", False)

    attack_result = None

    if matched:
        username   = verify_result.get("name", "Unknown")
        user_id    = verify_result.get("user_id", "")
        confidence = verify_result.get("confidence", 1.0)

        # Always run liveness on matched faces.
        # Without this, a printed photo of a registered person grants access.
        liveness = engine.analyze_frame(
            frame_rgb, record_attempt=False,
            attempt_success=True, client_ip=req.client_ip,
        )
        attack_result = liveness

        spoof_attacks = [a for a in liveness.get("attacks", [])
                         if a.get("attack_type") in ("photo_spoof", "deepfake")]
        if spoof_attacks:
            _log_access(event_type="unauthorized",
                        username=f"SPOOF of {username}",
                        user_id=user_id, confidence=confidence,
                        client_ip=req.client_ip)
            await manager.broadcast({"event": "attack_detected", "data": liveness})
            return {
                "verification": {**verify_result, "matched": False,
                                 "blocked": True,
                                 "reason": "Liveness check failed — photo spoof detected"},
                "attack_analysis": liveness,
            }

        access_entry = _log_access(
            event_type="authorized", username=username,
            user_id=user_id, confidence=confidence, client_ip=req.client_ip,
        )
        await manager.broadcast({"event": "access_granted", "data": access_entry})

    else:
        # ── UNMATCHED: could be unknown person or an attack ──────────────
        no_face_detected = (
            verify_result.get("message", "").lower().startswith("no face")
            or verify_result.get("success") is False
        )

        if no_face_detected:
            # Nothing to analyse — no face in frame
            pass
        else:
            # Log as unauthorized access attempt
            access_entry = _log_access(
                event_type  = "unauthorized",
                username    = "Unauthorized",
                user_id     = "",
                confidence  = 0.0,
                client_ip   = req.client_ip,
            )
            await manager.broadcast({
                "event": "access_denied",
                "data":  access_entry,
            })

            # Now run attack detection (this is a genuine unknown person)
            if req.check_attacks:
                attack_result = engine.analyze_frame(
                    frame_rgb,
                    record_attempt = True,
                    attempt_success = False,
                    client_ip = req.client_ip,
                )
                if attack_result["threat_detected"]:
                    await manager.broadcast({
                        "event": "attack_detected",
                        "data":  attack_result,
                    })

    return {
        "verification":    verify_result,
        "attack_analysis": attack_result,
    }


# ── Attack Analysis Only (no face verification involved) ─────────────────

@app.post("/api/attacks/analyze")
async def analyze_frame(req: AnalyzeFrameRequest):
    try:
        frame_rgb = b64_to_rgb(req.image_b64)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Image decode error: {e}")

    result = engine.analyze_frame(
        frame_rgb,
        record_attempt = False,
        client_ip = req.client_ip,
    )

    if result["threat_detected"]:
        await manager.broadcast({"event": "attack_detected", "data": result})

    return result


# ── Simulate Attack (Demo) ────────────────────────────────────────────────

@app.post("/api/attacks/simulate")
async def simulate_attack(req: SimulateAttackRequest):
    import random

    attack_type = req.attack_type
    if attack_type not in ATTACK_WEIGHTS:
        raise HTTPException(status_code=400, detail=f"Unknown attack type: {attack_type}")

    confidence  = round(random.uniform(0.70, 0.98), 4)
    demo_details = _demo_details(attack_type, confidence)

    entry = log_attack(
        attack_type,
        ATTACK_WEIGHTS[attack_type],
        confidence,
        {**demo_details, "simulated": True},
    )

    await manager.broadcast({
        "event": "attack_detected",
        "data": {
            "threat_detected": True,
            "attacks":         [entry],
            "max_severity":    entry["severity"],
            "simulated":       True,
        },
    })
    return {"simulated": True, "entry": entry}


def _demo_details(attack_type: str, confidence: float) -> dict:
    templates = {
        "photo_spoof": {"lbp_variance": 12.3, "low_freq_ratio": 0.87, "sat_variance": 210.5},
        "deepfake":    {"block_artifact_score": 0.72, "color_inconsistency": 0.55, "gradient_entropy": 2.1},
        "file_tamper": {"file": "data/faces.pkl", "expected": "a3f9c1…", "actual": "d7e2b4…"},
        "adversarial": {"noise_level": 14.5, "hf_kurtosis": 18.2, "hist_entropy": 4.1},
        "intrusion":   {"recent_failures": 7, "recent_attempts": 8, "window_seconds": 60},
        "replay":      {"frame_hash_match": True, "replay_delta_ms": 0},
    }
    return templates.get(attack_type, {})


# ── File Integrity ────────────────────────────────────────────────────────

@app.get("/api/integrity/baseline")
def establish_baseline():
    result = file_guard.establish_baseline()
    return {"status": "baseline_set", "files": list(result.keys())}


@app.get("/api/integrity/check")
async def check_integrity():
    result = file_guard.check_integrity()
    if result["status"] == "tampered":
        await manager.broadcast({"event": "file_tampered", "data": result})
    return result


# ── Logs & Stats ──────────────────────────────────────────────────────────

@app.get("/api/logs/attacks")
def attack_logs(limit: int = 100):
    """Security threat events only (spoof, deepfake, file tamper, adversarial, intrusion)."""
    return {"logs": get_attack_logs(limit)}


@app.get("/api/logs/access")
def access_logs(limit: int = 100):
    """
    Face recognition access events.
    Each entry has:
      event_type : 'authorized' | 'unauthorized'
      username   : matched name or 'Unauthorized'
      label      : human-readable string, e.g. 'Logged in by Alice'
    """
    return {"logs": get_access_logs(limit)}


@app.get("/api/logs/events")
def event_logs(limit: int = 100):
    """Legacy endpoint — face engine internal events."""
    return {"logs": get_logs(limit)}


@app.get("/api/stats")
def stats():
    return get_attack_stats()


# ── WebSocket ─────────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await manager.connect(ws)
    try:
        await ws.send_json({"event": "connected", "stats": get_attack_stats()})
        while True:
            await asyncio.sleep(5)
            await ws.send_json({"event": "heartbeat", "stats": get_attack_stats()})
    except WebSocketDisconnect:
        manager.disconnect(ws)


# ─────────────────────────────────────────────────────────────────────────── #
if __name__ == "__main__":
    file_guard.establish_baseline()
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
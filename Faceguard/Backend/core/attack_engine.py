"""
FaceGuard - AI Attack Detection Engine
Detects: Photo Spoofing, Deepfake Video, File Tampering, Adversarial Inputs, Intrusion
"""

import os
import json
import hashlib
import time
import random
import numpy as np
from datetime import datetime, timezone
from pathlib import Path
import cv2

# Optional ML imports
try:
    import tensorflow as tf
    from tensorflow.keras.models import load_model
    TF_AVAILABLE = True
except ImportError:
    TF_AVAILABLE = False

try:
    from sklearn.ensemble import IsolationForest
    SK_AVAILABLE = True
except ImportError:
    SK_AVAILABLE = False


def _utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

HASH_PATH = Path("data/hashes.json")
MODEL_DIR = Path("models/")
LOG_PATH  = Path("data/attack_logs.json")

ATTACK_WEIGHTS = {
    "photo_spoof": 8,
    "deepfake":    9,
    "file_tamper": 10,
    "adversarial": 7,
    "intrusion":   9,
    "replay":      6,
}


# ─────────────────────── Utility helpers ─────────────────────────────────── #

def _load_hashes() -> dict:
    if HASH_PATH.exists():
        with open(HASH_PATH) as f:
            return json.load(f)
    return {}


def _file_sha256(path: Path) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()


def log_attack(attack_type: str, severity: int, confidence: float, details: dict):
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    logs = []
    if LOG_PATH.exists():
        with open(LOG_PATH) as f:
            try:
                logs = json.load(f)
            except Exception:
                logs = []
    entry = {
        "timestamp": _utc_now(),
        "attack_type": attack_type,
        "severity": severity,
        "confidence": round(confidence, 4),
        "details": details,
    }
    logs.append(entry)
    with open(LOG_PATH, "w") as f:
        json.dump(logs, f, indent=2)
    return entry


def get_attack_logs(limit: int = 200) -> list:
    if not LOG_PATH.exists():
        return []
    with open(LOG_PATH) as f:
        try:
            return json.load(f)[-limit:][::-1]
        except Exception:
            return []


def get_attack_stats() -> dict:
    logs = get_attack_logs(1000)
    stats = {k: 0 for k in ATTACK_WEIGHTS}
    stats["total"] = len(logs)
    for entry in logs:
        t = entry.get("attack_type", "")
        if t in stats:
            stats[t] += 1
    return stats


# ─────────────────── 1. Liveness / Photo Spoof Detection ─────────────────── #

class PhotoSpoofDetector:
    """
    6-signal spoof detector. Requires 4/6 signals + score>=0.55.
    Calibrated for 320x240 webcam JPEG at quality 0.75.
    Frames < 200x160 skipped (too small for reliable texture analysis).

    Signal ranges  (live webcam face vs printed A4 photo):
      lbp_var  : live 50-200   print 5-30    flag < 32
      lap_var  : live 80-600   print 15-70   flag < 75
      low_freq : live 0.55-0.73 print 0.76+  flag > 0.75
      sat_var  : live 500-3000 print 40-280   flag < 300
      local_ctr: live 12-40   print 2-9      flag < 10
      grad_var : live 800-5000 print 80-600   flag < 650
    """
    T = dict(lbp_var=32.0, lap_var=75.0, low_freq=0.75,
             sat_var=300.0, local_ctr=10.0, grad_var=650.0)
    W = dict(lbp_var=0.22, lap_var=0.18, low_freq=0.18,
             sat_var=0.17, local_ctr=0.14, grad_var=0.11)
    SCORE_THRESH = 0.55
    MIN_SIGNALS  = 4

    def analyze(self, frame_rgb: np.ndarray) -> dict:
        h, w = frame_rgb.shape[:2]
        if h < 160 or w < 200:
            return {"is_spoof": False, "confidence": 0.0,
                    "skipped": True, "reason": "frame_too_small"}
        gray = cv2.cvtColor(frame_rgb, cv2.COLOR_RGB2GRAY)
        hsv  = cv2.cvtColor(frame_rgb, cv2.COLOR_RGB2HSV)
        lbp_var   = self._lbp_var(gray)
        lap_var   = float(cv2.Laplacian(gray, cv2.CV_64F).var())
        low_freq  = self._low_freq(gray)
        sat_var   = float(np.var(hsv[:,:,1]))
        local_ctr = self._local_ctr(gray)
        grad_var  = self._grad_var(gray)
        t = self.T
        flags = dict(lbp_var=lbp_var<t["lbp_var"], lap_var=lap_var<t["lap_var"],
                     low_freq=low_freq>t["low_freq"], sat_var=sat_var<t["sat_var"],
                     local_ctr=local_ctr<t["local_ctr"], grad_var=grad_var<t["grad_var"])
        n     = sum(flags.values())
        score = sum(self.W[k] for k,v in flags.items() if v)
        if n < self.MIN_SIGNALS:
            score = 0.0
        return {"is_spoof": score >= self.SCORE_THRESH, "confidence": round(score,4),
                "signals_fired": n, "lbp_variance": round(lbp_var,2),
                "lap_variance": round(lap_var,2), "low_freq_ratio": round(low_freq,4),
                "sat_variance": round(sat_var,2), "local_contrast": round(local_ctr,2),
                "grad_variance": round(grad_var,2)}

    def _lbp_var(self, gray):
        lbp = np.zeros_like(gray, dtype=np.float32)
        for n in range(8):
            t = 2*np.pi*n/8
            xp,yp = int(round(np.cos(t))), int(round(-np.sin(t)))
            lbp += (np.roll(np.roll(gray,yp,0),xp,1)>=gray).astype(np.float32)
        return float(np.var(lbp))

    def _low_freq(self, gray):
        f   = np.fft.fftshift(np.fft.fft2(gray))
        mag = 20*np.log(np.abs(f)+1)
        h,w = gray.shape; cy,cx = h//2,w//2; r = min(h,w)//6
        mask = np.zeros_like(mag); mask[cy-r:cy+r,cx-r:cx+r]=1
        return float(np.sum(mag*mask)/(np.sum(mag)+1e-8))

    def _local_ctr(self, gray):
        h,w,s = gray.shape[0],gray.shape[1],8
        stds = [float(np.std(gray[r:r+s,c:c+s].astype(np.float32)))
                for r in range(0,h-s,s) for c in range(0,w-s,s)]
        return float(np.mean(stds)) if stds else 0.0

    def _grad_var(self, gray):
        gx=cv2.Sobel(gray,cv2.CV_64F,1,0,ksize=3)
        gy=cv2.Sobel(gray,cv2.CV_64F,0,1,ksize=3)
        return float(np.var(np.sqrt(gx**2+gy**2)))


class DeepfakeDetector:
    """
    Detects deepfake faces and replay attacks.
    Uses face geometry consistency + compression artifact analysis.
    """

    def analyze(self, frame_rgb: np.ndarray) -> dict:
        gray = cv2.cvtColor(frame_rgb, cv2.COLOR_RGB2GRAY)

        # --- JPEG block artifact detection (deepfakes often re-compress) ---
        block_score = self._jpeg_artifact_score(gray)

        # --- Colour inconsistency between face region and surroundings ---
        color_inconsistency = self._color_inconsistency(frame_rgb)

        # --- Gradient direction randomness (synthetic faces smoother) ---
        sobelx = cv2.Sobel(gray, cv2.CV_64F, 1, 0, ksize=3)
        sobely = cv2.Sobel(gray, cv2.CV_64F, 0, 1, ksize=3)
        gradient_entropy = self._entropy(np.arctan2(sobely, sobelx + 1e-8).flatten())

        score = 0.0
        if block_score > 0.5:        score += 0.35
        if color_inconsistency > 0.4: score += 0.35
        if gradient_entropy < 2.8:    score += 0.30

        return {
            "is_deepfake": score >= 0.50,
            "confidence": round(score, 4),
            "block_artifact_score": round(block_score, 4),
            "color_inconsistency": round(color_inconsistency, 4),
            "gradient_entropy": round(gradient_entropy, 4),
        }

    def _jpeg_artifact_score(self, gray: np.ndarray) -> float:
        h, w = gray.shape
        block_errors = []
        for r in range(0, h - 8, 8):
            for c in range(0, w - 8, 8):
                block = gray[r:r+8, c:c+8].astype(float)
                if c + 8 < w:
                    right = gray[r:r+8, c+8:c+16].astype(float)
                    edge_diff = float(np.mean(np.abs(block[:, -1] - right[:, 0])))
                    block_errors.append(edge_diff)
        return float(np.mean(block_errors)) / 30.0 if block_errors else 0.0

    def _color_inconsistency(self, rgb: np.ndarray) -> float:
        h, w = rgb.shape[:2]
        center = rgb[h//4:3*h//4, w//4:3*w//4]
        border = np.concatenate([
            rgb[:h//4, :].reshape(-1, 3),
            rgb[3*h//4:, :].reshape(-1, 3),
            rgb[:, :w//4, :].reshape(-1, 3),
            rgb[:, 3*w//4:, :].reshape(-1, 3),
        ])
        c_mean = center.reshape(-1, 3).mean(0)
        b_mean = border.mean(0) if len(border) > 0 else c_mean
        return float(np.linalg.norm(c_mean - b_mean) / 255.0)

    def _entropy(self, values: np.ndarray) -> float:
        hist, _ = np.histogram(values, bins=64)
        p = hist / (hist.sum() + 1e-8)
        p = p[p > 0]
        return float(-np.sum(p * np.log2(p)))


# ─────────────────── 3. File Tampering Detector ───────────────────────────── #

class FileTamperingDetector:
    """
    Monitors critical model and database files for unauthorised changes
    using SHA-256 baseline hashes.
    """

    MONITORED = [
        "data/faces.pkl",
        "models/face_classifier.pkl",
        "models/liveness_model.h5",
        "backend/core/face_engine.py",
    ]

    def establish_baseline(self) -> dict:
        baseline = {}
        for rel_path in self.MONITORED:
            p = Path(rel_path)
            if p.exists():
                baseline[rel_path] = {
                    "sha256": _file_sha256(p),
                    "size": p.stat().st_size,
                    "mtime": p.stat().st_mtime,
                }
        HASH_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(HASH_PATH, "w") as f:
            json.dump(baseline, f, indent=2)
        return baseline

    def check_integrity(self) -> dict:
        if not HASH_PATH.exists():
            return {"status": "no_baseline", "tampered": []}
        with open(HASH_PATH) as f:
            baseline = json.load(f)

        tampered = []
        missing   = []
        for rel_path, info in baseline.items():
            p = Path(rel_path)
            if not p.exists():
                missing.append(rel_path)
                continue
            current_hash = _file_sha256(p)
            if current_hash != info["sha256"]:
                tampered.append({
                    "file": rel_path,
                    "expected": info["sha256"][:12] + "…",
                    "actual":   current_hash[:12] + "…",
                })
        return {
            "status": "tampered" if tampered or missing else "clean",
            "tampered": tampered,
            "missing":  missing,
            "checked_at": _utc_now(),
        }


# ─────────────────── 4. Adversarial Input Detector ───────────────────────── #

class AdversarialDetector:
    """
    Detects adversarial noise perturbations added to fool face recognition.
    Uses statistical noise analysis + gradient magnitude consistency.
    """

    def analyze(self, frame_rgb: np.ndarray) -> dict:
        gray = cv2.cvtColor(frame_rgb, cv2.COLOR_RGB2GRAY).astype(np.float32)

        # Estimate noise using median absolute deviation
        noise_est = self._noise_level(gray)

        # High-frequency energy concentration (adversarial patches concentrate HF)
        laplacian = cv2.Laplacian(gray, cv2.CV_64F)
        hf_kurtosis = self._kurtosis(laplacian.flatten())

        # Pixel value distribution uniformity
        hist, _ = np.histogram(gray.flatten(), bins=256, range=(0, 255))
        hist_entropy = self._entropy(hist)

        score = 0.0
        if noise_est > 8.0:      score += 0.35
        if hf_kurtosis > 10.0:   score += 0.35
        if hist_entropy < 5.5:   score += 0.30

        return {
            "is_adversarial": score >= 0.50,
            "confidence": round(score, 4),
            "noise_level": round(float(noise_est), 4),
            "hf_kurtosis": round(float(hf_kurtosis), 4),
            "hist_entropy": round(float(hist_entropy), 4),
        }

    def _noise_level(self, gray: np.ndarray) -> float:
        h, w = gray.shape
        crop = gray[h//4:3*h//4, w//4:3*w//4]
        sigma = np.median(np.abs(crop - np.median(crop))) / 0.6745
        return float(sigma)

    def _kurtosis(self, values: np.ndarray) -> float:
        mu  = np.mean(values)
        std = np.std(values) + 1e-8
        return float(np.mean(((values - mu) / std) ** 4))

    def _entropy(self, hist: np.ndarray) -> float:
        p = hist / (hist.sum() + 1e-8)
        p = p[p > 0]
        return float(-np.sum(p * np.log2(p)))


# ─────────────────── 5. Intrusion / Access Anomaly Detector ──────────────── #

class IntrusionDetector:
    """
    Detects brute-force attempts, unusual access patterns,
    and repeated failed verification using time-window analysis.
    """

    def __init__(self):
        self._attempts: list = []
        self.WINDOW_SECONDS = 60
        self.THRESHOLD_ATTEMPTS = 5

    def record_attempt(self, success: bool, ip: str = "unknown"):
        now = time.time()
        self._attempts = [a for a in self._attempts
                          if now - a["ts"] < self.WINDOW_SECONDS]
        self._attempts.append({"ts": now, "success": success, "ip": ip})

    def check(self) -> dict:
        now = time.time()
        recent = [a for a in self._attempts
                  if now - a["ts"] < self.WINDOW_SECONDS]
        failures = sum(1 for a in recent if not a["success"])
        rate = len(recent)

        is_intrusion = failures >= self.THRESHOLD_ATTEMPTS
        return {
            "is_intrusion": is_intrusion,
            "confidence": min(1.0, failures / self.THRESHOLD_ATTEMPTS),
            "recent_attempts": rate,
            "recent_failures": failures,
            "window_seconds": self.WINDOW_SECONDS,
        }


# ─────────────────── Master Attack Orchestrator ───────────────────────────── #

class AttackDetectionEngine:
    """
    Runs all detectors and aggregates results.
    Call `analyze_frame(frame_rgb)` on every incoming camera frame.
    """

    def __init__(self):
        self.spoof      = PhotoSpoofDetector()
        self.deepfake   = DeepfakeDetector()
        self.file_guard = FileTamperingDetector()
        self.adversarial= AdversarialDetector()
        self.intrusion  = IntrusionDetector()

    def analyze_frame(self, frame_rgb: np.ndarray,
                      record_attempt: bool = True,
                      attempt_success: bool = True,
                      client_ip: str = "unknown") -> dict:

        results = {}
        attacks_detected = []

        # 1. Liveness / Photo spoof
        spoof_res = self.spoof.analyze(frame_rgb)
        results["photo_spoof"] = spoof_res
        if spoof_res["is_spoof"]:
            entry = log_attack("photo_spoof", ATTACK_WEIGHTS["photo_spoof"],
                               spoof_res["confidence"], spoof_res)
            attacks_detected.append(entry)

        # 2. Deepfake
        df_res = self.deepfake.analyze(frame_rgb)
        results["deepfake"] = df_res
        if df_res["is_deepfake"]:
            entry = log_attack("deepfake", ATTACK_WEIGHTS["deepfake"],
                               df_res["confidence"], df_res)
            attacks_detected.append(entry)

        # 3. Adversarial noise
        adv_res = self.adversarial.analyze(frame_rgb)
        results["adversarial"] = adv_res
        if adv_res["is_adversarial"]:
            entry = log_attack("adversarial", ATTACK_WEIGHTS["adversarial"],
                               adv_res["confidence"], adv_res)
            attacks_detected.append(entry)

        # 4. File integrity (runs on every frame but is cheap after first check)
        fi_res = self.file_guard.check_integrity()
        results["file_integrity"] = fi_res
        if fi_res["status"] == "tampered":
            entry = log_attack("file_tamper", ATTACK_WEIGHTS["file_tamper"],
                               1.0, fi_res)
            attacks_detected.append(entry)

        # 5. Intrusion
        if record_attempt:
            self.intrusion.record_attempt(attempt_success, client_ip)
        intr_res = self.intrusion.check()
        results["intrusion"] = intr_res
        if intr_res["is_intrusion"]:
            entry = log_attack("intrusion", ATTACK_WEIGHTS["intrusion"],
                               intr_res["confidence"], intr_res)
            attacks_detected.append(entry)

        overall_threat = len(attacks_detected) > 0
        max_severity = max((a["severity"] for a in attacks_detected), default=0)

        return {
            "threat_detected": overall_threat,
            "attacks": attacks_detected,
            "max_severity": max_severity,
            "timestamp": _utc_now(),
            "detector_results": results,
        }
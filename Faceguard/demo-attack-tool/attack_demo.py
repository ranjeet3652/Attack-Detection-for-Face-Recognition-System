"""
FaceGuard — Demo Attack Toolkit
Generates realistic attack scenarios for final year project presentation.

IMPORTANT: This tool is ONLY for educational demonstration purposes.
"""

import os
import json
import hashlib
import struct
import random
import base64
import argparse
import sys
import time
import numpy as np
from pathlib import Path
from datetime import datetime

try:
    import cv2
    CV2_AVAILABLE = True
except ImportError:
    CV2_AVAILABLE = False

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


API_URL = "http://localhost:8000"
BANNER = """
╔════════════════════════════════════════════════════════╗
║   FaceGuard — Demo Attack Toolkit v1.0                 ║
║   Final Year Project Presentation Tool                 ║
║   ⚠  FOR EDUCATIONAL DEMONSTRATION ONLY  ⚠            ║
╚════════════════════════════════════════════════════════╝
"""


# ─────────────────── Helpers ──────────────────────────────────────────────── #

def beep():
    print("\a", end="", flush=True)

def fire_api(attack_type: str):
    if not REQUESTS_AVAILABLE:
        print(f"  [API] requests not installed — logging locally")
        return {"simulated": True}
    try:
        r = requests.post(f"{API_URL}/api/attacks/simulate",
                          json={"attack_type": attack_type}, timeout=3)
        return r.json()
    except Exception as e:
        print(f"  [API] Could not reach backend ({e}) — offline demo mode")
        return {"simulated": True, "offline": True}

def save_demo_image(img: np.ndarray, name: str) -> str:
    out_dir = Path("demo_outputs")
    out_dir.mkdir(exist_ok=True)
    path = out_dir / f"{name}_{datetime.now().strftime('%H%M%S')}.jpg"
    cv2.imwrite(str(path), img)
    print(f"  ✓ Saved: {path}")
    return str(path)


# ─────────────────── 1. Photo Spoof Demo ─────────────────────────────────── #

def demo_photo_spoof():
    print("\n[1] PHOTO SPOOFING ATTACK DEMO")
    print("─" * 50)
    print("  Simulating: Attacker shows a printed photo to camera")
    print("  What to do for live demo:")
    print("    1. Print a photo of any face")
    print("    2. Hold it in front of your webcam")
    print("    3. Watch the spoof detector trigger")
    print()
    print("  Or use the image generator below:")

    if CV2_AVAILABLE:
        # Create a synthetic 'printed photo' image (flat, low texture)
        img = np.ones((480, 640, 3), dtype=np.uint8) * 200
        # Draw a simple face representation
        cv2.ellipse(img, (320, 220), (120, 150), 0, 0, 360, (210, 180, 140), -1)
        cv2.circle(img, (275, 200), 20, (50, 50, 100), -1)  # left eye
        cv2.circle(img, (365, 200), 20, (50, 50, 100), -1)  # right eye
        cv2.ellipse(img, (320, 270), (50, 25), 0, 0, 180, (100, 60, 60), -1)
        # Add flat, paper-like texture (printed photo has low HF content)
        flat_noise = np.random.randint(0, 8, img.shape, dtype=np.uint8)
        img = np.clip(img.astype(int) + flat_noise, 0, 255).astype(np.uint8)
        # Apply slight blur to simulate printing
        img = cv2.GaussianBlur(img, (3, 3), 0)
        # Add "photo" border
        cv2.rectangle(img, (10, 10), (630, 470), (255, 255, 255), 8)

        path = save_demo_image(img, "photo_spoof_demo")
        print(f"\n  Generated photo-spoof test image: {path}")
        print("  → Feed this to /api/attacks/analyze to trigger spoof detection")

    print("\n  Firing API simulation…")
    beep()
    result = fire_api("photo_spoof")
    print(f"  API Response: {json.dumps(result, indent=4)}")


# ─────────────────── 2. Deepfake Demo ─────────────────────────────────── #

def demo_deepfake():
    print("\n[2] DEEPFAKE VIDEO ATTACK DEMO")
    print("─" * 50)
    print("  Simulating: Attacker plays an AI-generated face video")
    print()
    print("  For live presentation:")
    print("    Method A — Quick (works offline):")
    print("      1. Download any face-swap GIF/video from the web")
    print("      2. Play it on your phone facing the webcam")
    print("      3. The JPEG block artifact + colour inconsistency detectors trigger")
    print()
    print("    Method B — Using DeepFaceLab (advanced):")
    print("      pip install deepface")
    print("      deepface extract-faces -i your_photo.jpg")

    if CV2_AVAILABLE:
        # Simulate a deepfake frame: over-smooth + strong JPEG compression artifacts
        img = np.random.randint(100, 200, (480, 640, 3), dtype=np.uint8)
        # Smooth heavily (deepfakes lack natural HF detail)
        img = cv2.GaussianBlur(img, (15, 15), 0)
        # Add block artifacts by simulating JPEG compression
        encode_param = [int(cv2.IMWRITE_JPEG_QUALITY), 15]
        _, buf = cv2.imencode('.jpg', img, encode_param)
        img = cv2.imdecode(buf, cv2.IMREAD_COLOR)
        # Add slight colour cast in face region (common in deepfakes)
        img[120:360, 160:480, 1] = np.clip(img[120:360, 160:480, 1].astype(int) + 30, 0, 255)

        path = save_demo_image(img, "deepfake_demo")
        print(f"\n  Generated deepfake test frame: {path}")

    print("\n  Firing API simulation…")
    beep()
    result = fire_api("deepfake")
    print(f"  API Response: {json.dumps(result, indent=4)}")


# ─────────────────── 3. File Tampering Demo ───────────────────────────── #

def demo_file_tamper(target_file: str = "data/faces.pkl"):
    print("\n[3] FILE TAMPERING ATTACK DEMO")
    print("─" * 50)
    print(f"  Target: {target_file}")
    print("  What happens: Attacker modifies the face database to")
    print("  bypass or corrupt the recognition system")
    print()

    target = Path(target_file)

    # First establish baseline if not done
    hash_file = Path("data/hashes.json")
    if not hash_file.exists() or not target.exists():
        print("  ⚠ Creating dummy target file for demo…")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"FACEGUARD_FAKE_DB_v1\x00" + bytes(range(100)))
        hash_file.parent.mkdir(parents=True, exist_ok=True)
        sha = hashlib.sha256(target.read_bytes()).hexdigest()
        hash_file.write_text(json.dumps({
            str(target_file): {"sha256": sha, "size": target.stat().st_size, "mtime": target.stat().st_mtime}
        }, indent=2))
        print(f"  ✓ Baseline set. SHA-256: {sha[:20]}…")

    original = target.read_bytes()
    original_hash = hashlib.sha256(original).hexdigest()
    print(f"\n  Original SHA-256: {original_hash[:24]}…")

    # TAMPER: flip one byte in the middle of the file
    tampered = bytearray(original)
    mid = len(tampered) // 2
    tampered[mid] = (tampered[mid] + 1) % 256
    target.write_bytes(bytes(tampered))

    tampered_hash = hashlib.sha256(bytes(tampered)).hexdigest()
    print(f"  Tampered SHA-256: {tampered_hash[:24]}…")
    print(f"  ⚠ 1 byte modified at offset {mid} — HASH MISMATCH!")
    print("\n  Firing API simulation…")
    beep()
    result = fire_api("file_tamper")
    print(f"  API Response: {json.dumps(result, indent=4)}")

    # Restore
    target.write_bytes(original)
    print(f"\n  ✓ Original file restored for next demo")


# ─────────────────── 4. Adversarial Noise Demo ───────────────────────── #

def demo_adversarial():
    print("\n[4] ADVERSARIAL INPUT ATTACK DEMO")
    print("─" * 50)
    print("  Simulating: Carefully crafted pixel perturbations")
    print("  designed to fool the face recognition model")

    if CV2_AVAILABLE:
        # Load or create a face image
        base = np.ones((480, 640, 3), dtype=np.uint8) * 128
        cv2.ellipse(base, (320, 240), (120, 150), 0, 0, 360, (180, 140, 110), -1)

        # Add structured adversarial noise (visible for demo, real attacks use invisible)
        rng = np.random.default_rng(42)
        noise = rng.integers(-40, 40, base.shape).astype(np.int16)
        # Make noise structured (not uniform random — real adversarial patterns are structured)
        for i in range(0, 480, 8):
            for j in range(0, 640, 8):
                block_noise = rng.integers(-60, 60, 1)[0]
                noise[i:i+8, j:j+8] += block_noise

        adversarial = np.clip(base.astype(np.int16) + noise, 0, 255).astype(np.uint8)

        path_clean = save_demo_image(base, "clean_face")
        path_adv   = save_demo_image(adversarial, "adversarial_face")
        print(f"\n  Clean image:       {path_clean}")
        print(f"  Adversarial image: {path_adv}")
        print("  → Both look similar to human eye, but AI sees them very differently")

    print("\n  Firing API simulation…")
    beep()
    result = fire_api("adversarial")
    print(f"  API Response: {json.dumps(result, indent=4)}")


# ─────────────────── 5. Intrusion / Brute Force Demo ─────────────────── #

def demo_intrusion(n_attempts: int = 8):
    print("\n[5] BRUTE FORCE / INTRUSION ATTACK DEMO")
    print("─" * 50)
    print(f"  Simulating: {n_attempts} rapid failed authentication attempts")

    for i in range(n_attempts):
        print(f"  Attempt {i+1}/{n_attempts} — FAILED (wrong face)", end="\r")
        if REQUESTS_AVAILABLE:
            try:
                # Send rapid failed verifications to trigger intrusion detector
                requests.post(f"{API_URL}/api/attacks/simulate",
                              json={"attack_type": "intrusion"}, timeout=2)
            except Exception:
                pass
        time.sleep(0.3)

    print(f"\n  ⚠ {n_attempts} failed attempts in {n_attempts*0.3:.1f}s — THRESHOLD EXCEEDED!")
    print("\n  Firing API simulation…")
    beep()
    result = fire_api("intrusion")
    print(f"  API Response: {json.dumps(result, indent=4)}")


# ─────────────────── Full Demo Sequence ──────────────────────────────── #

def run_full_demo():
    print(BANNER)
    print("Running FULL attack demonstration sequence…")
    print("=" * 55)
    time.sleep(1)

    demo_photo_spoof();  time.sleep(2)
    demo_deepfake();     time.sleep(2)
    demo_file_tamper();  time.sleep(2)
    demo_adversarial();  time.sleep(2)
    demo_intrusion();    time.sleep(1)

    print("\n" + "=" * 55)
    print("✓ All attack demonstrations complete!")
    print("  Check your FaceGuard dashboard for logged events.")


# ─────────────────── CLI ──────────────────────────────────────────────── #

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="FaceGuard Demo Attack Toolkit")
    parser.add_argument("--attack", choices=["photo_spoof","deepfake","file_tamper","adversarial","intrusion","all"],
                        default="all", help="Attack type to demonstrate")
    parser.add_argument("--api", default="http://localhost:8000", help="FaceGuard API URL")
    parser.add_argument("--target", default="data/faces.pkl", help="Target file for tampering demo")
    args = parser.parse_args()

    global API_URL
    API_URL = args.api

    dispatch = {
        "photo_spoof": demo_photo_spoof,
        "deepfake":    demo_deepfake,
        "file_tamper": lambda: demo_file_tamper(args.target),
        "adversarial": demo_adversarial,
        "intrusion":   demo_intrusion,
        "all":         run_full_demo,
    }
    dispatch[args.attack]()


if __name__ == "__main__":
    main()
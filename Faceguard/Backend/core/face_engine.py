"""
FaceGuard - Face Recognition Engine
Uses cv2.face.LBPHFaceRecognizer (built into opencv-contrib-python).
No dlib, no face_recognition library required.
Falls back to face_recognition library if available.

LBPH confidence scores: LOWER = better match
  Same person across webcam frames: typically 0–70
  Different person:                 typically 80–150
  Rejection threshold:              85
"""

import json, hashlib, pickle, base64, os
import numpy as np
from datetime import datetime, timezone
from pathlib import Path
import cv2

try:
    import face_recognition
    FR = True
    print("[FaceEngine] face_recognition found — high-accuracy mode")
except ImportError:
    FR = False
    print("[FaceEngine] Using LBPH face recognizer (cv2.face)")

DB_PATH   = Path("data/faces.pkl")
LOG_PATH  = Path("data/logs.json")
HASH_PATH = Path("data/hashes.json")
MODEL_PATH= Path("data/lbph_model.yml")

_haar = None


def _utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cascade():
    global _haar
    if _haar is None:
        p = cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
        _haar = cv2.CascadeClassifier(p)
    return _haar


def ensure_dirs():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)


def _load_db():
    if DB_PATH.exists():
        with open(DB_PATH, "rb") as f:
            return pickle.load(f)
    return {}


def _save_db(db):
    with open(DB_PATH, "wb") as f:
        pickle.dump(db, f)
    _update_hash("faces.pkl", DB_PATH)


def _file_sha256(path):
    sha = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha.update(chunk)
    return sha.hexdigest()


def _update_hash(name, path):
    h = {}
    if HASH_PATH.exists():
        with open(HASH_PATH) as f:
            try: h = json.load(f)
            except: pass
    h[name] = {"sha256": _file_sha256(path), "updated": _utc_now(),
                "size": path.stat().st_size}
    with open(HASH_PATH, "w") as f:
        json.dump(h, f, indent=2)


def decode_base64_image(b64):
    if "," in b64:
        b64 = b64.split(",", 1)[1]
    arr = np.frombuffer(base64.b64decode(b64), dtype=np.uint8)
    return cv2.imdecode(arr, cv2.IMREAD_COLOR)


# ── Face detection ───────────────────────────────────────────────────────────

def _detect_face(img_bgr):
    """
    Detect largest frontal face. Return aligned 100x100 grayscale crop, or None.
    Tries multiple cascade settings + equalized image for robustness.
    """
    gray    = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)
    gray_eq = cv2.equalizeHist(gray)
    clf     = _cascade()

    for img_in in [gray, gray_eq]:
        for (sf, mn, ms) in [(1.1, 5, 80), (1.05, 4, 60), (1.1, 3, 40), (1.05, 2, 30)]:
            faces = clf.detectMultiScale(img_in, scaleFactor=sf,
                                         minNeighbors=mn, minSize=(ms, ms))
            if len(faces) > 0:
                x, y, w, h = max(faces, key=lambda f: f[2]*f[3])
                pad_x = int(w * 0.15)
                pad_y = int(h * 0.15)
                x1 = max(0, x - pad_x)
                y1 = max(0, y - pad_y)
                x2 = min(gray.shape[1], x + w + pad_x)
                y2 = min(gray.shape[0], y + h + pad_y)
                crop = gray[y1:y2, x1:x2]
                crop = cv2.resize(crop, (100, 100))
                # CLAHE normalises lighting variation between sessions
                crop = cv2.createCLAHE(clipLimit=3.0,
                                       tileGridSize=(8, 8)).apply(crop)
                return crop
    return None


# ── LBPH model helpers ───────────────────────────────────────────────────────

def _build_lbph_model(db):
    """
    Train a fresh LBPH model from all faces in db.
    Each user gets an integer label (index into db).
    Returns (model, id_to_label_map).
    """
    if not db:
        return None, {}

    model = cv2.face.LBPHFaceRecognizer_create(
        radius=2, neighbors=8, grid_x=8, grid_y=8,
        threshold=10000.0   # we apply our own threshold
    )

    images, labels = [], []
    uid_to_label = {}
    label_to_uid = {}

    for label_idx, (uid, data) in enumerate(db.items()):
        uid_to_label[uid] = label_idx
        label_to_uid[label_idx] = uid
        for face_arr in data["faces"]:
            images.append(face_arr)
            labels.append(label_idx)

    model.train(images, np.array(labels))
    return model, label_to_uid


def _retrain_and_save(db):
    """Retrain model after any change to db and save yml."""
    model, label_to_uid = _build_lbph_model(db)
    if model is not None:
        MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        model.save(str(MODEL_PATH))
    return model, label_to_uid


def _load_lbph_model(db):
    """Load saved model or retrain from db."""
    if MODEL_PATH.exists():
        model = cv2.face.LBPHFaceRecognizer_create(threshold=10000.0)
        model.read(str(MODEL_PATH))
        # Rebuild label→uid mapping from db order
        label_to_uid = {i: uid for i, uid in enumerate(db.keys())}
        return model, label_to_uid
    return _retrain_and_save(db)


# ── Registration ─────────────────────────────────────────────────────────────

def register_face(user_id, user_name, image_b64):
    """
    Register (or update) a face.
    Stores the raw grayscale 100x100 crop so LBPH can be retrained
    whenever new users are added.
    """
    ensure_dirs()
    img_bgr = decode_base64_image(image_b64)

    if FR:
        img_rgb   = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2RGB)
        locations = face_recognition.face_locations(img_rgb, model="hog")
        if not locations:
            return {"success": False, "message": "No face detected in image"}
        encs = face_recognition.face_encodings(img_rgb, locations)
        if not encs:
            return {"success": False, "message": "Could not encode face"}

        db = _load_db()
        if user_id in db:
            db[user_id]["faces_fr"].append(encs[0].tolist())
        else:
            db[user_id] = {"name": user_name, "faces_fr": [encs[0].tolist()],
                           "registered_at": _utc_now(), "verified_count": 0}
        _save_db(db)
        log_event("registration", {"user_id": user_id, "name": user_name, "status": "success"})
        return {"success": True, "message": f"Face registered for {user_name}",
                "user_id": user_id}

    # LBPH path
    crop = _detect_face(img_bgr)
    if crop is None:
        return {"success": False, "message": "No face detected in image"}

    db = _load_db()
    if user_id in db and "faces" in db[user_id]:
        # Add sample to existing user (up to 10 samples for robustness)
        db[user_id]["faces"].append(crop)
        if len(db[user_id]["faces"]) > 10:
            db[user_id]["faces"] = db[user_id]["faces"][-10:]
        n = len(db[user_id]["faces"])
    else:
        db[user_id] = {
            "name":          user_name,
            "faces":         [crop],   # list of 100x100 uint8 arrays
            "registered_at": _utc_now(),
            "verified_count": 0,
        }
        n = 1

    _save_db(db)
    _retrain_and_save(db)   # retrain after every registration

    log_event("registration", {"user_id": user_id, "name": user_name,
                                "status": "success", "samples": n})
    return {"success": True,
            "message": f"Face registered for {user_name} ({n} sample{'s' if n>1 else ''} stored)",
            "user_id": user_id, "samples": n}


def list_registered_users():
    db = _load_db()
    return [{"user_id": uid, "name": d["name"],
             "registered_at": d["registered_at"],
             "samples": len(d.get("faces", d.get("faces_fr", [])))}
            for uid, d in db.items()]


# ── Verification ─────────────────────────────────────────────────────────────

# LBPH threshold: confidence BELOW this → match (lower = more similar)
# Typical same-person webcam: 20–70
# Typical different person:   80–150
LBPH_THRESHOLD = 80.0

def verify_face(image_b64, tolerance=0.55):
    ensure_dirs()
    db = _load_db()
    if not db:
        return {"success": False, "message": "No faces registered"}

    img_bgr = decode_base64_image(image_b64)

    # ── face_recognition path ────────────────────────────────────────────
    if FR:
        img_rgb   = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2RGB)
        locations = face_recognition.face_locations(img_rgb, model="hog")
        if not locations:
            return {"success": False, "message": "No face detected"}
        encs = face_recognition.face_encodings(img_rgb, locations)
        if not encs:
            return {"success": False, "message": "Could not encode face"}
        q = np.array(encs[0])

        best_uid, best_dist = None, float("inf")
        for uid, data in db.items():
            stored = [np.array(e) for e in data.get("faces_fr", [])]
            if not stored:
                continue
            dists = face_recognition.face_distance(stored, q)
            d = float(np.min(dists))
            if d < best_dist:
                best_dist, best_uid = d, uid

        conf = round(1.0 - best_dist, 4)
        if best_uid and best_dist <= tolerance:
            db[best_uid]["verified_count"] = db[best_uid].get("verified_count", 0) + 1
            _save_db(db)
            return {"success": True, "matched": True, "user_id": best_uid,
                    "name": db[best_uid]["name"], "confidence": conf}
        return {"success": True, "matched": False,
                "confidence": max(0.0, conf), "message": "No match found"}

    # ── LBPH path ────────────────────────────────────────────────────────
    crop = _detect_face(img_bgr)
    if crop is None:
        return {"success": False, "message": "No face detected"}

    model, label_to_uid = _load_lbph_model(db)
    if model is None:
        return {"success": False, "message": "No model — register a face first"}

    pred_label, lbph_conf = model.predict(crop)
    matched_uid = label_to_uid.get(pred_label)

    log_event("verify_debug", {
        "lbph_confidence": round(lbph_conf, 2),
        "predicted_label": int(pred_label),
        "matched_uid":     matched_uid,
        "threshold":       LBPH_THRESHOLD,
    })

    if matched_uid and lbph_conf < LBPH_THRESHOLD:
        db[matched_uid]["verified_count"] = db[matched_uid].get("verified_count", 0) + 1
        _save_db(db)
        # Convert LBPH confidence (lower=better) to 0-1 score (higher=better)
        score = round(max(0.0, 1.0 - lbph_conf / LBPH_THRESHOLD), 4)
        log_event("verification", {"user_id": matched_uid,
                                   "name":    db[matched_uid]["name"],
                                   "lbph_conf": round(lbph_conf, 2),
                                   "status":  "matched"})
        return {"success": True, "matched": True,
                "user_id":    matched_uid,
                "name":       db[matched_uid]["name"],
                "confidence": score,
                "lbph_raw":   round(lbph_conf, 2)}

    log_event("verification", {"status": "no_match",
                               "lbph_conf": round(lbph_conf, 2)})
    return {"success": True, "matched": False,
            "confidence": 0.0,
            "message": "No match found",
            "lbph_raw": round(lbph_conf, 2)}


# ── Logging ──────────────────────────────────────────────────────────────────

def log_event(event_type, details):
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    logs = []
    if LOG_PATH.exists():
        with open(LOG_PATH) as f:
            try: logs = json.load(f)
            except: pass
    logs.append({"timestamp": _utc_now(), "type": event_type, **details})
    with open(LOG_PATH, "w") as f:
        json.dump(logs, f, indent=2)


def get_logs(limit=100):
    if not LOG_PATH.exists():
        return []
    with open(LOG_PATH) as f:
        try: logs = json.load(f)
        except: return []
    return logs[-limit:][::-1]
FaceGuard is a full-stack AI security system built as a Final Year Project. It combines facial recognition with a multi-layer attack detection engine that runs on every incoming camera frame in real time.
The system detects 5 attack vectors simultaneously, logs all security events, monitors file integrity using cryptographic hashing, and streams live alerts to a web dashboard and desktop GUI via WebSocket.

✨ Features
FeatureDetails👤 Face RegistrationRegister users via webcam; stores up to 10 LBPH training samples per user🔍 Face VerificationLBPH-based matching with optional deep learning (dlib) fallback🛡️ Photo Spoof Detection6-signal texture analysis — LBP, Laplacian, FFT, saturation, local contrast, gradient🎭 Deepfake DetectionJPEG artifact score + colour inconsistency + gradient entropy analysis📁 File Integrity MonitorSHA-256 hash baseline — detects any modification to DB or model files⚡ Adversarial Input DetectionMAD noise estimation + Laplacian kurtosis + histogram entropy🔐 Brute Force DetectionSliding 60-second window — alerts after 5+ failed attempts📡 Live WebSocket FeedReal-time attack events pushed to all connected clients🖥️ Desktop GUITkinter/CustomTkinter dark-themed dashboard🌐 Web DashboardBrowser-based live attack feed with webcam capture🎬 Demo ToolkitCLI tool to simulate all attack types for presentations

🏗️ Architecture
┌─────────────────────────────────────────────────────────────┐
│                        Clients                              │
│   ┌──────────────────┐         ┌──────────────────────┐    │
│   │  Web Dashboard   │         │   Desktop GUI (app.py)│    │
│   │  (index.html)    │         │   Tkinter / CTk       │    │
│   └────────┬─────────┘         └──────────┬───────────┘    │
│            │  REST + WebSocket             │                 │
└────────────┼──────────────────────────────┼─────────────────┘
             │                              │
┌────────────▼──────────────────────────────▼─────────────────┐
│                   FastAPI Backend (main.py)                  │
│   REST endpoints  ·  WebSocket manager  ·  Access log        │
├──────────────────────────┬──────────────────────────────────┤
│   face_engine.py         │   attack_engine.py               │
│   ─────────────          │   ─────────────────              │
│   Haar Cascade detect    │   PhotoSpoofDetector             │
│   LBPH Recognizer        │   DeepfakeDetector               │
│   face_recognition (opt) │   FileTamperingDetector          │
│   DB read/write (.pkl)   │   AdversarialDetector            │
│                          │   IntrusionDetector              │
│                          │   AttackDetectionEngine          │
└──────────────────────────┴──────────────────────────────────┘
                           │
┌──────────────────────────▼──────────────────────────────────┐
│                     File Storage                            │
│   data/faces.pkl  ·  data/lbph_model.yml                   │
│   data/hashes.json  ·  data/attack_logs.json               │
└─────────────────────────────────────────────────────────────┘

🛠️ Installation
Prerequisites

Python 3.10+
Webcam (for live demo)

1. Clone the repository
bashgit clone https://github.com/yourusername/faceguard.git
cd faceguard
2. Create a virtual environment
bashpython -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
3. Install required dependencies
bashpip install fastapi uvicorn pydantic opencv-contrib-python numpy requests Pillow websocket-client
4. Install optional dependencies (recommended)
bash# High-accuracy deep learning face recognition (requires CMake + dlib)
pip install face_recognition

# Neural network liveness model support
pip install tensorflow

# Anomaly detection for adversarial inputs
pip install scikit-learn

# Modern GUI theme
pip install customtkinter
5. Start the backend
bashpython main.py
The API will be available at http://localhost:8000
6. Open the web dashboard
Open index.html in your browser — it auto-connects to the backend.
7. (Optional) Launch the desktop GUI
bashpython app.py

🚀 Usage
Register a Face
bashcurl -X POST http://localhost:8000/api/faces/register \
  -H "Content-Type: application/json" \
  -d '{"user_id": "user_001", "user_name": "Alice", "image_b64": "<base64_image>"}'
Verify a Face
bashcurl -X POST http://localhost:8000/api/faces/verify \
  -H "Content-Type: application/json" \
  -d '{"image_b64": "<base64_image>", "check_attacks": true}'
The verification response includes both the recognition result and a full attack analysis:
json{
  "verification": {
    "success": true,
    "matched": true,
    "user_id": "user_001",
    "name": "Alice",
    "confidence": 0.8742
  },
  "attack_analysis": {
    "threat_detected": false,
    "attacks": [],
    "max_severity": 0
  }
}
Set File Integrity Baseline
bashcurl http://localhost:8000/api/integrity/baseline
Check File Integrity
bashcurl http://localhost:8000/api/integrity/check

🛡️ Attack Detection
How Each Detector Works
1. Photo Spoof Detector
Analyzes 6 texture and frequency signals on the incoming frame:
SignalThresholdWhat It CatchesLBP Variance< 32.0Flat printed photos have low texture complexityLaplacian Variance< 75.0Blur from printing or holding a photoLow-Frequency Ratio (FFT)> 0.75Printed images are dominated by low frequenciesSaturation Variance< 300.0Print ink lacks natural skin colour dynamicsLocal Contrast< 10.0Live faces have micro-texture; photos don'tGradient Variance< 650.0Photos have weak edge energy

Decision: ≥ 4 signals fired AND weighted score ≥ 0.55 → SPOOF DETECTED


2. Deepfake Detector
Three signals computed on each frame:

JPEG Block Artifact Score — measures discontinuities at 8×8 DCT block boundaries (deepfakes are heavily re-compressed)
Colour Inconsistency — compares HSV histograms between face region and surrounding area
Gradient Direction Entropy — synthetic faces have smoother, lower-entropy edge directions


Decision: Score ≥ 0.50 → DEEPFAKE DETECTED


3. File Tampering Detector
Monitors critical files using SHA-256 cryptographic hashing:
data/faces.pkl              ← Face database
models/face_classifier.pkl  ← Trained classifier
models/liveness_model.h5    ← Liveness model
core/face_engine.py         ← Core source code
Any modification (even 1 byte) produces a completely different hash → TAMPER DETECTED → severity 10/10 alert broadcast via WebSocket.

4. Adversarial Input Detector
SignalThresholdMethodNoise Level> 8.0Median Absolute Deviation (MAD) estimatorHF Kurtosis> 10.0Kurtosis of Laplacian responseHistogram Entropy< 5.5Shannon entropy of pixel histogram

5. Brute Force / Intrusion Detector

Maintains a 60-second sliding window of all login attempts
Logs client IP address per attempt
≥ 5 failures in the window → INTRUSION DETECTED
Confidence = min(1.0, failures / threshold)


Attack Severity Levels
Attack TypeSeverityColourFile Tampering10 / 10🔴 CriticalDeepfake Video9 / 10🔴 CriticalBrute Force9 / 10🔴 CriticalPhoto Spoof8 / 10🟠 HighAdversarial Input7 / 10🟣 HighReplay Attack6 / 10🟡 Medium

📡 API Reference
MethodEndpointDescriptionGET/Health checkPOST/api/faces/registerRegister a new faceGET/api/facesList all registered usersPOST/api/faces/verifyVerify face + run attack analysisPOST/api/attacks/analyzeAnalyze frame for attacks onlyPOST/api/attacks/simulateSimulate an attack (demo mode)GET/api/integrity/baselineSet SHA-256 file hash baselineGET/api/integrity/checkCompare current hashes to baselineGET/api/logs/attacksFetch security threat logGET/api/logs/accessFetch access events (authorized/unauthorized)GET/api/statsAggregate attack counts by typeWS/wsWebSocket — live attack event stream
Full interactive API docs available at: http://localhost:8000/docs

🎬 Demo Toolkit
The attack_demo.py script generates realistic attack scenarios for presentations.
bash# Run all attack demonstrations in sequence
python attack_demo.py --attack all

# Individual attacks
python attack_demo.py --attack photo_spoof
python attack_demo.py --attack deepfake
python attack_demo.py --attack file_tamper
python attack_demo.py --attack adversarial
python attack_demo.py --attack intrusion

# Point to a custom backend
python attack_demo.py --attack all --api http://localhost:8000
Demo outputs (synthetic attack images) are saved to demo_outputs/.

📁 Project Structure
faceguard/
│
├── main.py               # FastAPI backend — all routes, WebSocket manager
├── app.py                # Tkinter desktop GUI
├── index.html            # Web dashboard (open in browser)
├── attack_demo.py        # CLI demo toolkit for presentations
│
├── core/
│   ├── face_engine.py    # Face detection, LBPH training, registration, verification
│   └── attack_engine.py  # All 5 attack detectors + master orchestrator
│
├── data/                 # Auto-created at runtime
│   ├── faces.pkl         # Face database (pickle)
│   ├── lbph_model.yml    # Trained LBPH model weights
│   ├── hashes.json       # SHA-256 integrity baselines
│   ├── attack_logs.json  # Security threat event log
│   └── logs.json         # Face engine internal events
│
├── models/               # Place optional pre-trained models here
│   ├── liveness_model.h5 # (optional) TensorFlow liveness model
│   └── face_classifier.pkl
│
└── demo_outputs/         # Auto-created by demo toolkit

🧠 Models & Libraries
Core Libraries
PackagePurposefastapiREST API frameworkuvicornASGI serveropencv-contrib-pythonComputer vision + LBPH face recognizernumpyImage arrays and statistical analysisrequestsHTTP client for desktop appPillowImage display in Tkinterwebsocket-clientWebSocket in desktop GUI
Optional Libraries
PackageEnhancementface_recognitionSwitches to dlib 128-dim deep face encodingstensorflowNeural network liveness model supportscikit-learnIsolationForest adversarial anomaly detectioncustomtkinterModern dark-theme desktop GUI

⚠️ Known Limitations

Deepfake detection is signal-based and may miss high-quality modern deepfakes. A CNN trained on FaceForensics++ (e.g., XceptionNet) would significantly improve accuracy. The hook for this exists as models/liveness_model.h5.
LBPH recognition accuracy drops under significant lighting changes between registration and verification. Multiple sample registration (up to 10) mitigates this.
File storage is flat-file based — suitable for demo/research purposes. A production system would use a proper database with encryption.


🔮 Future Enhancements

 Train and integrate XceptionNet deepfake detection model on FaceForensics++
 Add 3D liveness (blink detection, head pose estimation)
 Encrypt the face database (faces.pkl)
 Add user authentication to the API
 Dockerize the full stack
 Add email/SMS alerting on critical attacks
 Support multi-camera streams


📄 License
This project is licensed under the MIT License — see LICENSE for details.

🎓 Academic Context
This project was developed as a Final Year Project (FYP) demonstrating applied concepts in:

Computer Vision & Face Recognition
Cybersecurity & Attack Detection
Real-time Web Systems (WebSocket, REST API)
Signal Processing (FFT, LBP, Sobel, CLAHE)


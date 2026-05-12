"""
FaceGuard Desktop Application
Cross-platform desktop app (Windows / macOS / Linux)
Built with tkinter + customtkinter (or tkinter fallback)
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import json
import time
import base64
import io
import os
import sys
from pathlib import Path
from datetime import datetime

try:
    import customtkinter as ctk
    CTK = True
except ImportError:
    CTK = False

try:
    import requests
    REQ = True
except ImportError:
    REQ = False

try:
    import cv2
    CV2 = True
except ImportError:
    CV2 = False

try:
    from PIL import Image, ImageTk
    PIL_AVAIL = True
except ImportError:
    PIL_AVAIL = False

try:
    import websocket as ws_lib
    WS = True
except ImportError:
    WS = False


# ─────────────────── Theme ───────────────────────────────────────────────── #
BG      = "#080c14"
BG2     = "#0e1520"
BG3     = "#141d2e"
BORDER  = "#1e2d45"
TEXT    = "#e2eaf6"
MUTED   = "#6b809e"
ACCENT  = "#3b82f6"
DANGER  = "#ef4444"
WARN    = "#f59e0b"
SUCCESS = "#22c55e"
PURPLE  = "#a855f7"

ATTACK_COLORS = {
    "photo_spoof": WARN, "deepfake": DANGER,
    "file_tamper": DANGER, "adversarial": PURPLE, "intrusion": DANGER,
}
ATTACK_LABELS = {
    "photo_spoof":"Photo Spoof", "deepfake":"Deepfake Video",
    "file_tamper":"File Tampering", "adversarial":"Adversarial Input",
    "intrusion":"Brute Force",
}


# ─────────────────── Main Application ────────────────────────────────────── #

class FaceGuardApp:

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("FaceGuard — Attack Detection System")
        self.root.geometry("1100x700")
        self.root.configure(bg=BG)
        self.root.minsize(900, 600)

        self.api_url = tk.StringVar(value="http://localhost:8000")
        self.ws_connected = False
        self.ws_thread = None
        self.camera_running = False
        self.cap = None
        self.attack_count = {"total":0, "photo_spoof":0, "deepfake":0,
                             "file_tamper":0, "adversarial":0, "intrusion":0}

        self._build_ui()
        self._start_ws_thread()
        self._refresh_stats_loop()

    # ── UI ────────────────────────────────────────────────────────────────── #

    def _build_ui(self):
        # Sidebar
        sidebar = tk.Frame(self.root, bg=BG2, width=200)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        sidebar.pack_propagate(False)

        logo = tk.Label(sidebar, text="⬡ FaceGuard", font=("Consolas",16,"bold"),
                        bg=BG2, fg=ACCENT)
        logo.pack(pady=(20,4), padx=16, anchor="w")
        tk.Label(sidebar, text="Attack Detection System", font=("Consolas",9),
                 bg=BG2, fg=MUTED).pack(padx=16, anchor="w")

        sep = tk.Frame(sidebar, bg=BORDER, height=1)
        sep.pack(fill=tk.X, pady=(16,8), padx=12)

        self.nav_btns = {}
        self.active_page = tk.StringVar(value="dashboard")
        pages = [("◈ Dashboard","dashboard"),("◉ Live Monitor","monitor"),
                 ("◎ Register Face","register"),("⚠ Attack Logs","logs"),
                 ("⚡ Demo","demo"),("⬢ File Integrity","integrity")]
        for label, key in pages:
            btn = tk.Button(sidebar, text=label, anchor="w", padx=16,
                            bg=BG2, fg=MUTED, font=("Segoe UI",11),
                            bd=0, relief=tk.FLAT, cursor="hand2",
                            command=lambda k=key: self._show_page(k))
            btn.pack(fill=tk.X, pady=1)
            self.nav_btns[key] = btn

        # API URL
        tk.Frame(sidebar, bg=BORDER, height=1).pack(fill=tk.X, pady=8, padx=12, side=tk.BOTTOM)
        api_frame = tk.Frame(sidebar, bg=BG2)
        api_frame.pack(side=tk.BOTTOM, fill=tk.X, padx=10, pady=10)
        tk.Label(api_frame, text="API URL", font=("Consolas",9), bg=BG2, fg=MUTED).pack(anchor="w")
        api_entry = tk.Entry(api_frame, textvariable=self.api_url, bg=BG3, fg=TEXT,
                             font=("Consolas",9), insertbackground=TEXT,
                             relief=tk.FLAT, bd=4)
        api_entry.pack(fill=tk.X, pady=3)
        tk.Button(api_frame, text="Connect", bg=ACCENT, fg="white",
                  font=("Segoe UI",10), bd=0, cursor="hand2",
                  command=self._reconnect).pack(fill=tk.X)

        self.ws_label = tk.Label(api_frame, text="● Disconnected", fg=DANGER,
                                 bg=BG2, font=("Consolas",9))
        self.ws_label.pack(pady=(4,0))

        # Main area
        self.main = tk.Frame(self.root, bg=BG)
        self.main.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.pages = {}
        self._build_dashboard()
        self._build_monitor()
        self._build_register()
        self._build_logs()
        self._build_demo()
        self._build_integrity()

        self._show_page("dashboard")

    def _show_page(self, key):
        for k, f in self.pages.items():
            f.pack_forget()
        self.pages[key].pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        for k, btn in self.nav_btns.items():
            btn.configure(bg=ACCENT if k==key else BG2,
                          fg="white" if k==key else MUTED)
        if key == "logs": self._load_logs()

    # ── Dashboard ─────────────────────────────────────────────────────────── #

    def _build_dashboard(self):
        f = tk.Frame(self.main, bg=BG)
        self.pages["dashboard"] = f

        tk.Label(f, text="Security Dashboard", font=("Segoe UI",18,"bold"),
                 bg=BG, fg=TEXT).pack(anchor="w")

        # Stat cards
        cards = tk.Frame(f, bg=BG)
        cards.pack(fill=tk.X, pady=(16,0))
        self.stat_vars = {}
        defs = [("Total Attacks","total",DANGER),("Photo Spoof","photo_spoof",WARN),
                ("Deepfake","deepfake",DANGER),("File Tamper","file_tamper",DANGER),
                ("Intrusions","intrusion",PURPLE)]
        for i,(label,key,col) in enumerate(defs):
            c = tk.Frame(cards, bg=BG2, relief=tk.FLAT)
            c.grid(row=0, column=i, padx=(0,10) if i<4 else 0, sticky="nsew")
            cards.columnconfigure(i, weight=1)
            v = tk.StringVar(value="0")
            tk.Label(c, textvariable=v, font=("Consolas",28,"bold"), bg=BG2, fg=col).pack(pady=(14,0))
            tk.Label(c, text=label, font=("Segoe UI",9), bg=BG2, fg=MUTED).pack(pady=(0,14))
            self.stat_vars[key] = v

        # Feed
        feed_frame = tk.Frame(f, bg=BG2)
        feed_frame.pack(fill=tk.BOTH, expand=True, pady=(16,0))
        tk.Label(feed_frame, text="LIVE ATTACK FEED", font=("Consolas",10),
                 bg=BG2, fg=MUTED).pack(anchor="w", padx=16, pady=(12,8))

        self.feed_text = tk.Text(feed_frame, bg=BG3, fg=TEXT, font=("Consolas",10),
                                 relief=tk.FLAT, bd=8, state=tk.DISABLED, height=16,
                                 wrap=tk.WORD)
        self.feed_text.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0,12))
        self.feed_text.tag_configure("danger", foreground=DANGER)
        self.feed_text.tag_configure("warn",   foreground=WARN)
        self.feed_text.tag_configure("muted",  foreground=MUTED)
        self.feed_text.tag_configure("accent", foreground=ACCENT)

    def _add_feed_entry(self, attack: dict):
        t = self.feed_text
        t.configure(state=tk.NORMAL)
        ts  = datetime.now().strftime("%H:%M:%S")
        typ = ATTACK_LABELS.get(attack.get("attack_type",""), attack.get("attack_type",""))
        sev = attack.get("severity",0)
        conf= attack.get("confidence",0)
        tag = "danger" if sev >= 9 else "warn"
        t.insert("1.0", f"\n")
        t.insert("1.0", f"  {typ}  |  {conf*100:.1f}% conf  |  Sev {sev}/10", tag)
        t.insert("1.0", f"[{ts}] ⚠ ATTACK: ", tag)
        if len(t.get("1.0","end").split("\n")) > 60:
            t.delete("60.0", tk.END)
        t.configure(state=tk.DISABLED)

    # ── Monitor ───────────────────────────────────────────────────────────── #

    def _build_monitor(self):
        f = tk.Frame(self.main, bg=BG)
        self.pages["monitor"] = f
        tk.Label(f, text="Live Camera Monitor", font=("Segoe UI",18,"bold"), bg=BG, fg=TEXT).pack(anchor="w")

        ctrl = tk.Frame(f, bg=BG)
        ctrl.pack(anchor="w", pady=8)
        tk.Button(ctrl, text="▶ Start", bg=SUCCESS, fg="white", font=("Segoe UI",11),
                  bd=0, padx=16, pady=6, cursor="hand2",
                  command=self._start_monitor).pack(side=tk.LEFT, padx=(0,8))
        tk.Button(ctrl, text="■ Stop", bg=DANGER, fg="white", font=("Segoe UI",11),
                  bd=0, padx=16, pady=6, cursor="hand2",
                  command=self._stop_monitor).pack(side=tk.LEFT)

        row = tk.Frame(f, bg=BG)
        row.pack(fill=tk.BOTH, expand=True)

        self.cam_label = tk.Label(row, bg="#000", width=60, height=20, text="Camera stopped",
                                  fg=MUTED, font=("Consolas",11))
        self.cam_label.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0,10))

        det_frame = tk.Frame(row, bg=BG2, width=260)
        det_frame.pack(side=tk.RIGHT, fill=tk.Y)
        det_frame.pack_propagate(False)
        tk.Label(det_frame, text="DETECTOR RESULTS", font=("Consolas",10),
                 bg=BG2, fg=MUTED).pack(padx=12, pady=(12,8), anchor="w")
        self.det_vars = {}
        for key, label in [("spoof","Liveness/Spoof"),("deepfake","Deepfake"),
                           ("adversarial","Adversarial"),("file","File Integrity"),
                           ("intrusion","Intrusion")]:
            row2 = tk.Frame(det_frame, bg=BG2)
            row2.pack(fill=tk.X, padx=12, pady=3)
            tk.Label(row2, text=label, font=("Segoe UI",10), bg=BG2, fg=MUTED).pack(side=tk.LEFT)
            v = tk.StringVar(value="—")
            lbl = tk.Label(row2, textvariable=v, font=("Consolas",9), bg=BG2, fg=MUTED)
            lbl.pack(side=tk.RIGHT)
            self.det_vars[key] = (v, lbl)

    def _start_monitor(self):
        if CV2:
            self.cap = cv2.VideoCapture(0)
            self.camera_running = True
            threading.Thread(target=self._camera_loop, daemon=True).start()
        else:
            messagebox.showwarning("OpenCV missing", "Install opencv-python to use live camera.")

    def _stop_monitor(self):
        self.camera_running = False
        if self.cap:
            self.cap.release()
            self.cap = None
        self.cam_label.configure(image="", text="Camera stopped")

    def _camera_loop(self):
        last_analyze = 0
        while self.camera_running and self.cap and self.cap.isOpened():
            ret, frame = self.cap.read()
            if not ret:
                break
            # Show frame
            if PIL_AVAIL:
                rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
                img = Image.fromarray(rgb).resize((540, 380))
                photo = ImageTk.PhotoImage(img)
                self.cam_label.configure(image=photo, text="")
                self.cam_label.image = photo

            # Analyze every 2 seconds
            now = time.time()
            if now - last_analyze > 2.0 and REQ:
                last_analyze = now
                _, buf = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 60])
                b64 = base64.b64encode(buf.tobytes()).decode()
                threading.Thread(target=self._analyze_frame, args=(b64,), daemon=True).start()

            time.sleep(0.033)  # ~30fps

    def _analyze_frame(self, b64: str):
        try:
            r = requests.post(f"{self.api_url.get()}/api/attacks/analyze",
                              json={"image_b64": b64}, timeout=3)
            d = r.json()
            self.root.after(0, lambda: self._update_detectors(d))
        except Exception:
            pass

    def _update_detectors(self, data: dict):
        det = data.get("detector_results", {})
        sp = det.get("photo_spoof", {})
        df = det.get("deepfake", {})
        ad = det.get("adversarial", {})
        fi = det.get("file_integrity", {})
        ir = det.get("intrusion", {})

        def set_det(key, ok, text):
            v, lbl = self.det_vars[key]
            v.set(text)
            lbl.configure(fg=SUCCESS if ok else DANGER)

        set_det("spoof",    not sp.get("is_spoof",False),    "Clean" if not sp.get("is_spoof") else "SPOOF!")
        set_det("deepfake", not df.get("is_deepfake",False),  "Clean" if not df.get("is_deepfake") else "DEEPFAKE!")
        set_det("adversarial",not ad.get("is_adversarial",False),"Clean" if not ad.get("is_adversarial") else "ATTACK!")
        set_det("file",     fi.get("status","")=="clean",     fi.get("status","—").upper())
        set_det("intrusion",not ir.get("is_intrusion",False),"Clear" if not ir.get("is_intrusion") else "INTRUSION!")

        if data.get("threat_detected"):
            for a in data.get("attacks",[]):
                self._add_feed_entry(a)
            self._beep()

    # ── Register ──────────────────────────────────────────────────────────── #

    def _build_register(self):
        f = tk.Frame(self.main, bg=BG)
        self.pages["register"] = f
        tk.Label(f, text="Face Registration", font=("Segoe UI",18,"bold"), bg=BG, fg=TEXT).pack(anchor="w", pady=(0,12))

        row = tk.Frame(f, bg=BG)
        row.pack(fill=tk.BOTH, expand=True)

        left = tk.Frame(row, bg=BG2)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0,10))
        tk.Label(left, text="USER ID", font=("Consolas",9), bg=BG2, fg=MUTED).pack(anchor="w", padx=14, pady=(12,2))
        self.reg_id = tk.Entry(left, bg=BG3, fg=TEXT, font=("Segoe UI",11), relief=tk.FLAT, bd=6, insertbackground=TEXT)
        self.reg_id.pack(fill=tk.X, padx=14)
        tk.Label(left, text="FULL NAME", font=("Consolas",9), bg=BG2, fg=MUTED).pack(anchor="w", padx=14, pady=(8,2))
        self.reg_name = tk.Entry(left, bg=BG3, fg=TEXT, font=("Segoe UI",11), relief=tk.FLAT, bd=6, insertbackground=TEXT)
        self.reg_name.pack(fill=tk.X, padx=14)

        self.reg_cam = tk.Label(left, bg="#000", height=10, text="Click 'Camera' to start", fg=MUTED, font=("Consolas",10))
        self.reg_cam.pack(fill=tk.BOTH, expand=True, padx=14, pady=10)
        self.reg_captured = None

        btns = tk.Frame(left, bg=BG2)
        btns.pack(fill=tk.X, padx=14, pady=(0,10))
        tk.Button(btns, text="📷 Camera", bg=BG3, fg=TEXT, font=("Segoe UI",10), bd=0, cursor="hand2",
                  command=self._start_reg_camera).pack(side=tk.LEFT, padx=(0,6))
        tk.Button(btns, text="⊙ Capture", bg=BG3, fg=TEXT, font=("Segoe UI",10), bd=0, cursor="hand2",
                  command=self._capture_reg).pack(side=tk.LEFT, padx=(0,6))
        tk.Button(btns, text="Register →", bg=ACCENT, fg="white", font=("Segoe UI",10), bd=0, cursor="hand2",
                  command=self._submit_reg).pack(side=tk.RIGHT)

        self.reg_status = tk.Label(left, text="", font=("Consolas",9), bg=BG2, fg=MUTED)
        self.reg_status.pack(padx=14, pady=(0,12))

        right = tk.Frame(row, bg=BG2, width=260)
        right.pack(side=tk.RIGHT, fill=tk.Y)
        right.pack_propagate(False)
        tk.Label(right, text="REGISTERED USERS", font=("Consolas",10), bg=BG2, fg=MUTED).pack(padx=12, pady=(12,8), anchor="w")
        self.user_list = tk.Listbox(right, bg=BG3, fg=TEXT, font=("Segoe UI",10),
                                    relief=tk.FLAT, bd=0, selectbackground=ACCENT)
        self.user_list.pack(fill=tk.BOTH, expand=True, padx=12)
        tk.Button(right, text="↻ Refresh", bg=BG3, fg=MUTED, font=("Segoe UI",9),
                  bd=0, cursor="hand2", command=self._load_users).pack(pady=8)
        self._load_users()

    def _start_reg_camera(self):
        if not CV2:
            messagebox.showwarning("OpenCV missing","Install opencv-python")
            return
        self.reg_cap = cv2.VideoCapture(0)
        self.reg_cam_running = True
        threading.Thread(target=self._reg_cam_loop, daemon=True).start()

    def _reg_cam_loop(self):
        while self.reg_cam_running:
            ret, frame = self.reg_cap.read()
            if not ret: break
            if PIL_AVAIL:
                rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
                img = Image.fromarray(rgb).resize((300, 220))
                photo = ImageTk.PhotoImage(img)
                self.reg_cam.configure(image=photo, text="")
                self.reg_cam.image = photo
                self._last_frame = frame
            time.sleep(0.05)

    def _capture_reg(self):
        if hasattr(self, '_last_frame') and self._last_frame is not None:
            frame = self._last_frame
            _, buf = cv2.imencode(".jpg", frame)
            self.reg_captured = "data:image/jpeg;base64," + base64.b64encode(buf.tobytes()).decode()
            self.reg_cam_running = False
            self.reg_status.configure(text="✓ Image captured", fg=SUCCESS)

    def _submit_reg(self):
        uid  = self.reg_id.get().strip()
        name = self.reg_name.get().strip()
        if not uid or not name:
            self.reg_status.configure(text="✗ Please fill User ID and Name", fg=DANGER)
            return
        if not self.reg_captured:
            self.reg_status.configure(text="✗ Please capture a photo", fg=DANGER)
            return
        if not REQ:
            self.reg_status.configure(text="⚠ requests not installed", fg=WARN)
            return
        self.reg_status.configure(text="⏳ Registering…", fg=MUTED)
        def do():
            try:
                r = requests.post(f"{self.api_url.get()}/api/faces/register",
                                  json={"user_id":uid,"user_name":name,"image_b64":self.reg_captured},
                                  timeout=10)
                d = r.json()
                msg = ("✓ " if d.get("success") else "✗ ") + d.get("message","")
                color = SUCCESS if d.get("success") else DANGER
                self.root.after(0, lambda: self.reg_status.configure(text=msg, fg=color))
                self.root.after(0, self._load_users)
            except Exception as e:
                self.root.after(0, lambda: self.reg_status.configure(text=f"✗ {e}", fg=DANGER))
        threading.Thread(target=do, daemon=True).start()

    def _load_users(self):
        if not REQ: return
        def do():
            try:
                r = requests.get(f"{self.api_url.get()}/api/faces", timeout=3)
                users = r.json().get("users", [])
                self.root.after(0, lambda: self._render_users(users))
            except Exception:
                pass
        threading.Thread(target=do, daemon=True).start()

    def _render_users(self, users):
        self.user_list.delete(0, tk.END)
        for u in users:
            self.user_list.insert(tk.END, f"  {u['name']}  ({u['user_id']})")

    # ── Logs ──────────────────────────────────────────────────────────────── #

    def _build_logs(self):
        f = tk.Frame(self.main, bg=BG)
        self.pages["logs"] = f
        tk.Label(f, text="Attack Logs", font=("Segoe UI",18,"bold"), bg=BG, fg=TEXT).pack(anchor="w")
        tk.Button(f, text="↻ Refresh", bg=BG3, fg=MUTED, font=("Segoe UI",10),
                  bd=0, cursor="hand2", command=self._load_logs).pack(anchor="e", pady=8)

        cols = ("Time","Type","Confidence","Severity","Demo")
        self.log_tree = ttk.Treeview(f, columns=cols, show="headings", height=20)
        for col in cols:
            self.log_tree.heading(col, text=col)
            self.log_tree.column(col, width=140 if col!="Demo" else 60)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background=BG2, foreground=TEXT,
                         fieldbackground=BG2, rowheight=26, font=("Segoe UI",10))
        style.configure("Treeview.Heading", background=BG3, foreground=MUTED, font=("Consolas",9))
        self.log_tree.pack(fill=tk.BOTH, expand=True)

    def _load_logs(self):
        if not REQ: return
        def do():
            try:
                r = requests.get(f"{self.api_url.get()}/api/logs/attacks?limit=100", timeout=3)
                logs = r.json().get("logs", [])
                self.root.after(0, lambda: self._render_logs(logs))
            except Exception:
                pass
        threading.Thread(target=do, daemon=True).start()

    def _render_logs(self, logs):
        for row in self.log_tree.get_children():
            self.log_tree.delete(row)
        for l in logs:
            ts   = l.get("timestamp","")[:19].replace("T"," ")
            typ  = ATTACK_LABELS.get(l.get("attack_type",""), l.get("attack_type",""))
            conf = f"{l.get('confidence',0)*100:.1f}%"
            sev  = f"{l.get('severity',0)}/10"
            demo = "Yes" if l.get("details",{}).get("simulated") else "No"
            self.log_tree.insert("", tk.END, values=(ts, typ, conf, sev, demo))

    # ── Demo ──────────────────────────────────────────────────────────────── #

    def _build_demo(self):
        f = tk.Frame(self.main, bg=BG)
        self.pages["demo"] = f
        tk.Label(f, text="Demo Attack Simulator", font=("Segoe UI",18,"bold"), bg=BG, fg=TEXT).pack(anchor="w")
        tk.Label(f, text="Simulate attack events for your presentation", font=("Segoe UI",10),
                 bg=BG, fg=MUTED).pack(anchor="w", pady=(0,16))

        grid = tk.Frame(f, bg=BG)
        grid.pack(fill=tk.X)
        attacks = [
            ("📷 Photo Spoofing","photo_spoof",WARN,"Printed photo / tablet screen attack"),
            ("🎭 Deepfake Video","deepfake",DANGER,"AI-generated face video"),
            ("📁 File Tampering","file_tamper",DANGER,"Database or model file modification"),
            ("🔒 Adversarial Input","adversarial",PURPLE,"Invisible pixel perturbation"),
            ("🔐 Brute Force","intrusion",DANGER,"Repeated authentication attempts"),
            ("⚡ Run All Attacks","all",ACCENT,"Fire all attack types in sequence"),
        ]
        for i,(label,key,col,desc) in enumerate(attacks):
            c = tk.Frame(grid, bg=BG2)
            c.grid(row=i//3, column=i%3, padx=(0,8) if i%3<2 else 0,
                   pady=(0,8), sticky="nsew")
            grid.columnconfigure(i%3, weight=1)
            tk.Label(c, text=label, font=("Segoe UI",12,"bold"), bg=BG2, fg=col).pack(padx=14, pady=(14,4), anchor="w")
            tk.Label(c, text=desc, font=("Segoe UI",9), bg=BG2, fg=MUTED,
                     wraplength=200, justify=tk.LEFT).pack(padx=14, pady=(0,10), anchor="w")
            tk.Button(c,text="⚡ Simulate",bg=col if col != ACCENT else "#3b82f6",
                      fg=col, font=("Segoe UI",10,"bold"), bd=0, pady=6, cursor="hand2",
                      command=lambda k=key: self._simulate(k)).pack(padx=14, pady=(0,14), fill=tk.X)

        self.demo_output = tk.Text(f, height=8, bg=BG3, fg=MUTED, font=("Consolas",9),
                                   relief=tk.FLAT, bd=8, state=tk.DISABLED)
        self.demo_output.pack(fill=tk.X, pady=(16,0))

    def _simulate(self, attack_type: str):
        if attack_type == "all":
            def run_all():
                for t in ["photo_spoof","deepfake","file_tamper","adversarial","intrusion"]:
                    self.root.after(0, lambda t=t: self._simulate(t))
                    time.sleep(1.2)
            threading.Thread(target=run_all, daemon=True).start()
            return

        def do():
            try:
                if REQ:
                    r = requests.post(f"{self.api_url.get()}/api/attacks/simulate",
                                      json={"attack_type": attack_type}, timeout=3)
                    d = r.json()
                else:
                    d = {"simulated":True,"offline":True,"attack_type":attack_type}

                self.root.after(0, lambda: self._show_demo_output(d))
                if "entry" in d:
                    self.root.after(0, lambda: self._add_feed_entry(d["entry"]))
                    self.root.after(0, lambda: self._update_stat(d["entry"].get("attack_type","")))
            except Exception as e:
                # Offline fallback
                entry = {
                    "timestamp":datetime.utcnow().isoformat(), "attack_type":attack_type,
                    "severity":{"photo_spoof":8,"deepfake":9,"file_tamper":10,"adversarial":7,"intrusion":9}.get(attack_type,7),
                    "confidence":round(__import__("random").uniform(0.70,0.98),4),
                    "details":{"simulated":True},
                }
                self.root.after(0, lambda: self._add_feed_entry(entry))
                self.root.after(0, lambda: self._update_stat(attack_type))
            self._beep()
        threading.Thread(target=do, daemon=True).start()

    def _show_demo_output(self, data):
        self.demo_output.configure(state=tk.NORMAL)
        self.demo_output.delete("1.0", tk.END)
        self.demo_output.insert("1.0", json.dumps(data, indent=2))
        self.demo_output.configure(state=tk.DISABLED)

    def _update_stat(self, attack_type: str):
        self.attack_count["total"] += 1
        if attack_type in self.attack_count:
            self.attack_count[attack_type] += 1
        for key, v in self.stat_vars.items():
            mapped = attack_type if key != "intrusion" else "intrusion"
            if key == "total":
                v.set(str(self.attack_count["total"]))
            elif key in self.attack_count:
                v.set(str(self.attack_count[key]))

    # ── File Integrity ─────────────────────────────────────────────────────  #

    def _build_integrity(self):
        f = tk.Frame(self.main, bg=BG)
        self.pages["integrity"] = f
        tk.Label(f, text="File Integrity Monitor", font=("Segoe UI",18,"bold"), bg=BG, fg=TEXT).pack(anchor="w")

        btns = tk.Frame(f, bg=BG)
        btns.pack(anchor="w", pady=8)
        tk.Button(btns, text="⊕ Set Baseline", bg=BG3, fg=TEXT, font=("Segoe UI",10),
                  bd=0, padx=14, pady=6, cursor="hand2",
                  command=self._set_baseline).pack(side=tk.LEFT, padx=(0,8))
        tk.Button(btns, text="↻ Check Now", bg=ACCENT, fg="white", font=("Segoe UI",10),
                  bd=0, padx=14, pady=6, cursor="hand2",
                  command=self._check_integrity).pack(side=tk.LEFT)

        self.int_text = tk.Text(f, height=20, bg=BG2, fg=TEXT, font=("Consolas",10),
                                relief=tk.FLAT, bd=8, state=tk.DISABLED)
        self.int_text.pack(fill=tk.BOTH, expand=True)
        self.int_text.tag_configure("ok",      foreground=SUCCESS)
        self.int_text.tag_configure("bad",     foreground=DANGER)
        self.int_text.tag_configure("muted",   foreground=MUTED)

    def _set_baseline(self):
        if not REQ: return
        def do():
            try:
                r = requests.get(f"{self.api_url.get()}/api/integrity/baseline", timeout=3)
                d = r.json()
                self.root.after(0, lambda: self._int_write(f"✓ Baseline set for {len(d.get('files',[]))} files\n", "ok"))
            except Exception as e:
                self.root.after(0, lambda: self._int_write(f"✗ Error: {e}\n", "bad"))
        threading.Thread(target=do, daemon=True).start()

    def _check_integrity(self):
        if not REQ: return
        def do():
            try:
                r = requests.get(f"{self.api_url.get()}/api/integrity/check", timeout=3)
                d = r.json()
                self.root.after(0, lambda: self._render_integrity(d))
            except Exception as e:
                self.root.after(0, lambda: self._int_write(f"✗ Error: {e}\n", "bad"))
        threading.Thread(target=do, daemon=True).start()

    def _render_integrity(self, d):
        self.int_text.configure(state=tk.NORMAL)
        self.int_text.delete("1.0", tk.END)
        if d["status"] == "clean":
            self.int_text.insert(tk.END, "✓ All files intact — no tampering detected\n", "ok")
        elif d["status"] == "no_baseline":
            self.int_text.insert(tk.END, "⚠ No baseline set. Click 'Set Baseline' first.\n", "muted")
        else:
            self.int_text.insert(tk.END, f"⚠ TAMPERING DETECTED ({len(d.get('tampered',[]))} files)\n\n", "bad")
            for t in d.get("tampered", []):
                self.int_text.insert(tk.END, f"  File:     {t['file']}\n", "bad")
                self.int_text.insert(tk.END, f"  Expected: {t['expected']}\n", "muted")
                self.int_text.insert(tk.END, f"  Actual:   {t['actual']}\n\n", "bad")
        self.int_text.configure(state=tk.DISABLED)

    def _int_write(self, text, tag="muted"):
        self.int_text.configure(state=tk.NORMAL)
        self.int_text.insert(tk.END, text, tag)
        self.int_text.configure(state=tk.DISABLED)

    # ── WebSocket ─────────────────────────────────────────────────────────── #

    def _start_ws_thread(self):
        threading.Thread(target=self._ws_loop, daemon=True).start()

    def _ws_loop(self):
        while True:
            try:
                if WS:
                    wsurl = self.api_url.get().replace("http","ws") + "/ws"
                    conn = ws_lib.WebSocketApp(wsurl,
                        on_open=lambda ws: self.root.after(0, lambda: self.ws_label.configure(text="● Connected", fg=SUCCESS)),
                        on_close=lambda ws,c,m: self.root.after(0, lambda: self.ws_label.configure(text="● Disconnected", fg=DANGER)),
                        on_message=self._on_ws_msg,
                    )
                    conn.run_forever()
            except Exception:
                pass
            time.sleep(5)

    def _on_ws_msg(self, ws_app, msg):
        try:
            d = json.loads(msg)
            if d.get("event") in ("attack_detected","file_tampered"):
                self.root.after(0, lambda: self._handle_attack(d.get("data",{})))
            if d.get("stats"):
                self.root.after(0, lambda: self._update_stats(d["stats"]))
        except Exception:
            pass

    def _handle_attack(self, data):
        for a in data.get("attacks", []):
            self._add_feed_entry(a)
            self._update_stat(a.get("attack_type",""))
        self._beep()

    def _update_stats(self, s):
        if "total" in self.stat_vars:
            self.stat_vars["total"].set(str(s.get("total",0)))
        for key in ["photo_spoof","deepfake","file_tamper","intrusion"]:
            if key in self.stat_vars:
                self.stat_vars[key].set(str(s.get(key,0)))

    def _reconnect(self):
        self._start_ws_thread()
        self._load_users()

    def _refresh_stats_loop(self):
        if REQ:
            def do():
                try:
                    r = requests.get(f"{self.api_url.get()}/api/stats", timeout=2)
                    s = r.json()
                    self.root.after(0, lambda: self._update_stats(s))
                except Exception:
                    pass
            threading.Thread(target=do, daemon=True).start()
        self.root.after(15000, self._refresh_stats_loop)

    def _beep(self):
        try:
            import winsound
            winsound.Beep(880, 300)
        except Exception:
            print("\a", end="", flush=True)


# ─────────────────── Entry point ─────────────────────────────────────────── #

def main():
    root = tk.Tk()
    app = FaceGuardApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
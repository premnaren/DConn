#!/usr/bin/env python3
"""
DConn Windows 11 Desktop Application
Backed by the compiled Swift 6 `DConnApp --engine` (DConnCore cryptography + Noise XX).

Provides two real interactive workspaces:
1. Live P2P Mesh Messenger (Real Multi-Window + Wi-Fi LAN UDP + Android Bridge)
   - Spawn multiple independent DConn windows or connect across Wi-Fi to Android/Windows peers
   - Exchange real DConn v3 binary frames (HMAC-SHA256 dynamic wireIDs, Noise XX, Mode A & Mode B)
2. Custom Mesh Topology Studio (Interactive Graph Canvas + Arbitrary Multi-Hop Simulator)
   - Create/remove/drag arbitrary named devices, connect/disconnect any links,
     pair any two nodes via Noise XX through multi-hop blind relays, rotate epochs, & inspect leaks.
"""

import argparse
import base64
import json
import math
import os
import queue
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk


BG_DARK = "#0b1120"
BG_PANEL = "#111c33"
BG_CARD = "#172542"
BG_INPUT = "#080d1a"
FG_TEXT = "#e2e8f0"
FG_MUTED = "#94a3b8"
ACCENT = "#38bdf8"
ACCENT_2 = "#818cf8"
SUCCESS = "#22c55e"
WARN = "#f59e0b"
DANGER = "#ef4444"

LAN_UDP_PORT = 47891
LOCAL_REGISTRY_PATH = os.path.join(tempfile.gettempdir(), "dconn_live_peers.json")


def _decode_wire_sender_and_type(raw: bytes) -> tuple[int, str]:
    """Extracts (msg_type, sender_wire_hex) from a raw DConn v3 packet for peer discovery display."""
    if len(raw) < 24:
        return (0, "")
    msg_type = raw[1]
    sender_hex = raw[16:24].hex()
    return (msg_type, sender_hex)


class DConnDesktopApp:
    def __init__(self, root: tk.Tk, node_name: str = "Prem-PC", headless_test: bool = False) -> None:
        self.root = root
        self.default_label = node_name
        self.root.title(f"DConn — Privacy-Preserving BLE/Mesh App [{node_name}]")
        self.root.geometry("1260x820")
        self.root.minsize(1020, 680)
        self.root.configure(bg=BG_DARK)

        self.proc: subprocess.Popen | None = None
        self.req_lock = threading.Lock()
        self.ui_queue: queue.Queue[dict] = queue.Queue()

        # State snapshots from Swift 6 engine
        self.sandbox_state: dict = {"nodes": [], "edges": [], "events": [], "captures": [], "metrics": {}}
        self.live_state: dict = {"label": node_name, "wireID": "-", "epoch": 0, "peers": [], "publicMessages": [], "privateMessages": [], "metrics": {}}

        # Graph Canvas coordinates & drag state
        self.node_positions: dict[str, tuple[float, float]] = {}
        self.drag_node: str | None = None
        self.selected_node: str | None = None

        # Live UDP Mesh transport state
        self.live_online = False
        self.udp_sock: socket.socket | None = None
        self.udp_port: int = 0
        self.live_peers_net: dict[str, dict] = {}  # wireID -> {"addr": (ip, port), "label": str, "last_seen": float}
        self.instance_id = f"{os.getpid()}-{int(time.time() * 1000)}"

        self._configure_styles()
        self._build_ui()

        if not headless_test:
            self.root.protocol("WM_DELETE_WINDOW", self._on_close)
            threading.Thread(target=self._start_swift_engine, daemon=True).start()
            self.root.after(80, self._process_ui_queue)
            self.root.after(2000, self._live_beacon_tick)

    def _configure_styles(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background=BG_DARK)
        style.configure("Panel.TFrame", background=BG_PANEL)
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("TLabel", background=BG_DARK, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("Panel.TLabel", background=BG_PANEL, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=BG_PANEL, foreground=FG_MUTED, font=("Segoe UI", 9))
        style.configure("Header.TLabel", background=BG_PANEL, foreground=ACCENT, font=("Segoe UI", 11, "bold"))
        style.configure("Title.TLabel", background=BG_DARK, foreground=ACCENT, font=("Segoe UI", 14, "bold"))
        style.configure("TNotebook", background=BG_DARK, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG_PANEL, foreground=FG_TEXT, padding=(14, 8), font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", ACCENT)], foreground=[("selected", "#081020")])
        style.configure("Accent.TButton", background=ACCENT, foreground="#081020", font=("Segoe UI", 9, "bold"), padding=(10, 6))
        style.configure("Action.TButton", background="#243454", foreground=FG_TEXT, font=("Segoe UI", 9, "bold"), padding=(10, 6))
        style.configure("Danger.TButton", background=DANGER, foreground="#ffffff", font=("Segoe UI", 9, "bold"), padding=(10, 6))

    def _build_ui(self) -> None:
        # Top Header Bar
        top = ttk.Frame(self.root, padding=(12, 10))
        top.pack(fill="x")

        ttk.Label(top, text="DConn", style="Title.TLabel").pack(side="left")
        ttk.Label(top, text="Decentralized Privacy Mesh", foreground=FG_MUTED, font=("Segoe UI", 10)).pack(side="left", padx=(8, 16))
        self.engine_status_var = tk.StringVar(value="Starting Swift 6 DConnCore Engine...")
        self.engine_status_lbl = ttk.Label(top, textvariable=self.engine_status_var, foreground=WARN, font=("Segoe UI", 9, "bold"))
        self.engine_status_lbl.pack(side="left")

        right_hdr = ttk.Frame(top)
        right_hdr.pack(side="right")
        ttk.Button(right_hdr, text="+ Launch 2nd App Window", style="Accent.TButton", command=self._launch_second_window).pack(side="left", padx=4)

        # Primary Mode Tabs
        self.main_tabs = ttk.Notebook(self.root)
        self.main_tabs.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        self._build_live_tab()
        self._build_studio_tab()

    # =========================================================================
    # TAB 1: LIVE P2P MESH MESSENGER (MULTI-WINDOW + LAN WI-FI + ANDROID)
    # =========================================================================
    def _build_live_tab(self) -> None:
        tab = ttk.Frame(self.main_tabs, style="Panel.TFrame", padding=12)
        self.main_tabs.add(tab, text="Live P2P Mesh (Real Multi-Window & Wi-Fi/Android)")

        # Top connection & identity bar
        bar = tk.Frame(tab, bg=BG_CARD, padx=10, pady=8)
        bar.pack(fill="x", pady=(0, 10))

        tk.Label(bar, text="Your Device Name:", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.live_name_entry = tk.Entry(bar, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, width=18, font=("Segoe UI", 10))
        self.live_name_entry.insert(0, self.default_label)
        self.live_name_entry.pack(side="left", padx=6)
        ttk.Button(bar, text="Apply Name", style="Action.TButton", command=self._live_apply_name).pack(side="left", padx=(0, 10))

        self.live_online_var = tk.StringVar(value="Go Online (LAN & Multi-Window)")
        self.live_online_btn = ttk.Button(bar, textvariable=self.live_online_var, style="Accent.TButton", command=self._toggle_live_online)
        self.live_online_btn.pack(side="left", padx=4)

        ttk.Button(bar, text="Rotate Epoch (+1h)", style="Action.TButton", command=self._live_rotate).pack(side="left", padx=4)
        ttk.Button(bar, text="Panic Wipe Keys", style="Danger.TButton", command=self._live_wipe).pack(side="right", padx=4)

        # Body Split: Left Local Identity + Live Peers | Right Chat & Inspector
        body = ttk.Frame(tab, style="Panel.TFrame")
        body.pack(fill="both", expand=True)

        left = ttk.Frame(body, style="Panel.TFrame", width=340)
        left.pack(side="left", fill="y", padx=(0, 10))
        left.pack_propagate(False)

        id_card = tk.Frame(left, bg=BG_CARD, padx=10, pady=10)
        id_card.pack(fill="x", pady=(0, 10))
        tk.Label(id_card, text="This Device Ephemeral Identity", bg=BG_CARD, fg=ACCENT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
        self.live_id_var = tk.StringVar(value="Initializing...")
        tk.Label(id_card, textvariable=self.live_id_var, bg=BG_CARD, fg=FG_TEXT, font=("Consolas", 9), justify="left").pack(anchor="w", pady=(4, 0))

        tk.Label(left, text="Discovered Live Peers (Click to Select)", bg=BG_PANEL, fg=ACCENT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
        tk.Label(left, text="Auto-discovers other DConn windows & Wi-Fi/Android nodes", bg=BG_PANEL, fg=FG_MUTED, font=("Segoe UI", 8)).pack(anchor="w", pady=(0, 4))

        self.live_peers_list = tk.Listbox(left, bg=BG_INPUT, fg=FG_TEXT, selectbackground=ACCENT, selectforeground="#081020", font=("Consolas", 9), height=14, borderwidth=0)
        self.live_peers_list.pack(fill="both", expand=True)

        peer_btns = ttk.Frame(left, style="Panel.TFrame")
        peer_btns.pack(fill="x", pady=(8, 0))
        ttk.Button(peer_btns, text="Pair Noise XX", style="Accent.TButton", command=self._live_pair_selected).pack(side="left", fill="x", expand=True, padx=(0, 4))
        ttk.Button(peer_btns, text="Verify OOB", style="Action.TButton", command=self._live_verify_selected).pack(side="left", fill="x", expand=True, padx=(4, 0))

        # Right: Live Chats & Observer
        right = ttk.Frame(body, style="Panel.TFrame")
        right.pack(side="left", fill="both", expand=True)

        chat_tabs = ttk.Notebook(right)
        chat_tabs.pack(fill="both", expand=True)

        # Live Mode A: Public Chat
        t_pub = ttk.Frame(chat_tabs, style="Panel.TFrame", padding=8)
        chat_tabs.add(t_pub, text="Public Mesh Chat (Mode A)")
        self.live_pub_log = scrolledtext.ScrolledText(t_pub, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 10), state="disabled", wrap="word")
        self.live_pub_log.pack(fill="both", expand=True, pady=(0, 8))
        p_row = ttk.Frame(t_pub, style="Panel.TFrame")
        p_row.pack(fill="x")
        self.live_pub_entry = tk.Entry(p_row, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, font=("Segoe UI", 10))
        self.live_pub_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.live_pub_entry.bind("<Return>", lambda _e: self._live_send_pub())
        ttk.Button(p_row, text="Broadcast Public Message", style="Accent.TButton", command=self._live_send_pub).pack(side="left")

        # Live Mode B: Private Encrypted P2P Chat
        t_dm = ttk.Frame(chat_tabs, style="Panel.TFrame", padding=8)
        chat_tabs.add(t_dm, text="Private P2P Encrypted Chat (Mode B)")
        self.live_dm_log = scrolledtext.ScrolledText(t_dm, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 10), state="disabled", wrap="word")
        self.live_dm_log.pack(fill="both", expand=True, pady=(0, 8))
        d_row = ttk.Frame(t_dm, style="Panel.TFrame")
        d_row.pack(fill="x")
        self.live_dm_entry = tk.Entry(d_row, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, font=("Segoe UI", 10))
        self.live_dm_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.live_dm_entry.bind("<Return>", lambda _e: self._live_send_dm())
        ttk.Button(d_row, text="Send Encrypted to Selected Peer", style="Accent.TButton", command=self._live_send_dm).pack(side="left")

        # Live Traffic Log
        t_log = ttk.Frame(chat_tabs, style="Panel.TFrame", padding=8)
        chat_tabs.add(t_log, text="Live Network & Privacy Metrics")
        self.live_net_log = scrolledtext.ScrolledText(t_log, bg=BG_INPUT, fg="#cbd5e1", font=("Consolas", 9), state="disabled", wrap="word")
        self.live_net_log.pack(fill="both", expand=True)

    # =========================================================================
    # TAB 2: CUSTOM MESH TOPOLOGY STUDIO (ARBITRARY GRAPH + MULTI-HOP SIM)
    # =========================================================================
    def _build_studio_tab(self) -> None:
        tab = ttk.Frame(self.main_tabs, style="Panel.TFrame", padding=12)
        self.main_tabs.add(tab, text="Custom Mesh Topology Studio (Interactive Graph)")

        # Top Builder Controls
        ctrl = tk.Frame(tab, bg=BG_CARD, padx=10, pady=8)
        ctrl.pack(fill="x", pady=(0, 10))

        tk.Label(ctrl, text="New Device:", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.new_node_entry = tk.Entry(ctrl, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, width=14, font=("Segoe UI", 10))
        self.new_node_entry.pack(side="left", padx=6)
        self.new_node_entry.bind("<Return>", lambda _e: self._studio_add_node())
        ttk.Button(ctrl, text="+ Add Node", style="Accent.TButton", command=self._studio_add_node).pack(side="left", padx=(0, 12))

        tk.Label(ctrl, text="Link:", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.edge_a_cb = ttk.Combobox(ctrl, state="readonly", width=11)
        self.edge_a_cb.pack(side="left", padx=4)
        self.edge_b_cb = ttk.Combobox(ctrl, state="readonly", width=11)
        self.edge_b_cb.pack(side="left", padx=4)
        ttk.Button(ctrl, text="Connect", style="Action.TButton", command=lambda: self._studio_link(True)).pack(side="left", padx=2)
        ttk.Button(ctrl, text="Disconnect", style="Action.TButton", command=lambda: self._studio_link(False)).pack(side="left", padx=(2, 12))

        ttk.Button(ctrl, text="Rotate Epoch (+1h)", style="Action.TButton", command=lambda: self._send_rpc({"op": "rotate", "seconds": 3600})).pack(side="left", padx=3)
        ttk.Button(ctrl, text="Reset Graph", style="Action.TButton", command=lambda: self._send_rpc({"op": "reset"})).pack(side="right", padx=3)

        # Main Split: Interactive Canvas Left | Action & Logs Right
        split = ttk.Frame(tab, style="Panel.TFrame")
        split.pack(fill="both", expand=True)

        # Canvas + Selected Node Inspector
        left = ttk.Frame(split, style="Panel.TFrame")
        left.pack(side="left", fill="both", expand=True, padx=(0, 10))

        self.canvas = tk.Canvas(left, bg=BG_INPUT, highlightthickness=1, highlightbackground="#334155")
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<ButtonPress-1>", self._on_canvas_press)
        self.canvas.bind("<B1-Motion>", self._on_canvas_drag)
        self.canvas.bind("<ButtonRelease-1>", self._on_canvas_release)

        sel_bar = tk.Frame(left, bg=BG_CARD, padx=10, pady=8)
        sel_bar.pack(fill="x", pady=(8, 0))
        self.selected_node_var = tk.StringVar(value="Click a node on the graph to inspect its Dynamic Identity")
        tk.Label(sel_bar, textvariable=self.selected_node_var, bg=BG_CARD, fg=FG_TEXT, font=("Consolas", 9), justify="left").pack(side="left", fill="x", expand=True)
        ttk.Button(sel_bar, text="Emit AnnounceV2", style="Action.TButton", command=self._studio_announce_selected).pack(side="right", padx=4)
        ttk.Button(sel_bar, text="Wipe & Remove", style="Danger.TButton", command=self._studio_remove_selected).pack(side="right", padx=4)

        # Right: Real Messaging Between Any Nodes + Passive Observer
        right = ttk.Frame(split, style="Panel.TFrame", width=480)
        right.pack(side="left", fill="both")
        right.pack_propagate(False)

        msg_box = tk.Frame(right, bg=BG_CARD, padx=10, pady=10)
        msg_box.pack(fill="x", pady=(0, 8))
        tk.Label(msg_box, text="Send Mode A Public or Mode B Noise XX Private DM", bg=BG_CARD, fg=ACCENT, font=("Segoe UI", 10, "bold")).pack(anchor="w")

        route_row = ttk.Frame(msg_box, style="Card.TFrame")
        route_row.pack(fill="x", pady=6)
        tk.Label(route_row, text="From:", bg=BG_CARD, fg=FG_TEXT).pack(side="left")
        self.msg_from_cb = ttk.Combobox(route_row, state="readonly", width=11)
        self.msg_from_cb.pack(side="left", padx=4)
        tk.Label(route_row, text="To (DM):", bg=BG_CARD, fg=FG_TEXT).pack(side="left", padx=(6, 0))
        self.msg_to_cb = ttk.Combobox(route_row, state="readonly", width=11)
        self.msg_to_cb.pack(side="left", padx=4)
        ttk.Button(route_row, text="Pair Noise XX", style="Accent.TButton", command=self._studio_pair).pack(side="left", padx=4)
        ttk.Button(route_row, text="OOB", style="Action.TButton", command=self._studio_verify).pack(side="left")

        txt_row = ttk.Frame(msg_box, style="Card.TFrame")
        txt_row.pack(fill="x")
        self.studio_msg_entry = tk.Entry(txt_row, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, font=("Segoe UI", 10))
        self.studio_msg_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.studio_msg_entry.bind("<Return>", lambda _e: self._studio_send_dm())
        ttk.Button(txt_row, text="Broadcast (A)", style="Action.TButton", command=self._studio_send_pub).pack(side="left", padx=2)
        ttk.Button(txt_row, text="Encrypt DM (B)", style="Accent.TButton", command=self._studio_send_dm).pack(side="left", padx=2)

        sub_tabs = ttk.Notebook(right)
        sub_tabs.pack(fill="both", expand=True)

        t_ev = ttk.Frame(sub_tabs, style="Panel.TFrame", padding=6)
        sub_tabs.add(t_ev, text="Mesh Hop Log")
        self.studio_events_log = scrolledtext.ScrolledText(t_ev, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9), state="disabled", wrap="word")
        self.studio_events_log.pack(fill="both", expand=True)

        t_in = ttk.Frame(sub_tabs, style="Panel.TFrame", padding=6)
        sub_tabs.add(t_in, text="Node Inboxes")
        self.studio_inbox_log = scrolledtext.ScrolledText(t_in, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9), state="disabled", wrap="word")
        self.studio_inbox_log.pack(fill="both", expand=True)

        t_ob = ttk.Frame(sub_tabs, style="Panel.TFrame", padding=6)
        sub_tabs.add(t_ob, text="Passive Observer")
        self.studio_obs_log = scrolledtext.ScrolledText(t_ob, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9), state="disabled", wrap="word")
        self.studio_obs_log.pack(fill="both", expand=True)

    # =========================================================================
    # SWIFT 6 ENGINE BACKEND (UNBUFFERED JSON-LINE RPC IN WSL 2)
    # =========================================================================
    def _start_swift_engine(self) -> None:
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        wsl_repo = "/mnt/" + repo_root[0].lower() + repo_root[2:].replace("\\", "/")
        prep_script = (
            '[ -f "$HOME/.local/share/swiftly/env.sh" ] && . "$HOME/.local/share/swiftly/env.sh"\n'
            'for d in "$HOME"/.local/share/swift-toolchains/*/usr/bin; do [ -d "$d" ] && export PATH="$d:$PATH"; done\n'
            f'cd "{wsl_repo}"\n'
            'BIN_DIR="$HOME/.cache/dconn-wsl-build/out/Products/Debug-linux-x86_64"\n'
            'if [ ! -x "$BIN_DIR/DConnApp" ] || [ DConn/App/DConnEngineRunner.swift -nt "$BIN_DIR/DConnApp" ]; then\n'
            '  swift build --scratch-path "$HOME/.cache/dconn-wsl-build" --product DConnApp >&2\n'
            'fi\n'
            'BIN_DIR=$(swift build --scratch-path "$HOME/.cache/dconn-wsl-build" --show-bin-path)\n'
            'echo "$BIN_DIR/DConnApp"\n'
        )
        try:
            prep = subprocess.run(
                ["wsl.exe", "-d", "Ubuntu", "bash", "-s"],
                input=prep_script.encode("utf-8"),
                capture_output=True,
                timeout=120,
            )
            if prep.returncode != 0:
                err = prep.stderr.decode("utf-8", errors="replace")
                self.ui_queue.put({"type": "engine_error", "error": f"Swift build failed: {err[-300:]}"})
                return

            bin_path = prep.stdout.decode("utf-8", errors="replace").strip().splitlines()[-1].strip()
            self.proc = subprocess.Popen(
                ["wsl.exe", "-d", "Ubuntu", bin_path, "--engine"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
            assert self.proc.stdout is not None
            first = self.proc.stdout.readline().decode("utf-8", errors="replace").strip()
            if first:
                data = json.loads(first)
                self.ui_queue.put({"type": "rpc_response", "payload": data})
            # Initialize Live Node with user's configured label
            self._send_rpc({"op": "live_init", "label": self.default_label})
            self.ui_queue.put({"type": "engine_ready"})
        except Exception as exc:
            self.ui_queue.put({"type": "engine_error", "error": str(exc)})

    def _send_rpc(self, req: dict, on_done=None) -> None:
        def worker() -> None:
            with self.req_lock:
                if not self.proc or not self.proc.stdin or not self.proc.stdout or self.proc.poll() is not None:
                    self.ui_queue.put({"type": "engine_error", "error": "Swift 6 engine is not running"})
                    return
                try:
                    line = (json.dumps(req) + "\n").encode("utf-8")
                    self.proc.stdin.write(line)
                    self.proc.stdin.flush()
                    resp_raw = self.proc.stdout.readline().decode("utf-8", errors="replace").strip()
                    if not resp_raw:
                        return
                    resp = json.loads(resp_raw)
                    self.ui_queue.put({"type": "rpc_response", "payload": resp})
                    if on_done:
                        on_done(resp)
                except Exception as exc:
                    self.ui_queue.put({"type": "engine_error", "error": str(exc)})

        threading.Thread(target=worker, daemon=True).start()

    def _process_ui_queue(self) -> None:
        while not self.ui_queue.empty():
            item = self.ui_queue.get_nowait()
            kind = item.get("type")
            if kind == "engine_ready":
                self.engine_status_var.set("Swift 6 DConnCore Engine Ready (<1ms)")
                self.engine_status_lbl.configure(foreground=SUCCESS)
            elif kind == "engine_error":
                self.engine_status_var.set(f"Engine Error: {item.get('error')}")
                self.engine_status_lbl.configure(foreground=DANGER)
            elif kind == "live_net_log":
                self._append_text(self.live_net_log, item["text"])
            elif kind == "rpc_response":
                payload = item["payload"]
                if not payload.get("ok", True) and payload.get("error"):
                    self._append_text(self.live_net_log, f"[ERROR] {payload['error']}")
                    if payload.get("op") in ("pair", "dm", "verify"):
                        messagebox.showwarning("DConn Action", payload["error"])
                if payload.get("detail"):
                    self._append_text(self.live_net_log, f"[NODE] {payload['detail']}")
                if "sandbox" in payload:
                    self.sandbox_state = payload["sandbox"]
                    self._refresh_studio_views()
                if "live" in payload:
                    self.live_state = payload["live"]
                    self._refresh_live_views()
        self.root.after(80, self._process_ui_queue)

    # =========================================================================
    # LIVE MULTI-WINDOW & LAN MESH TRANSPORT
    # =========================================================================
    def _launch_second_window(self) -> None:
        idx = 2
        try:
            idx = len(self.live_peers_net) + 2
        except Exception:
            pass
        subprocess.Popen([sys.executable, os.path.abspath(__file__), "--name", f"Device-{idx}"])

    def _live_apply_name(self) -> None:
        name = self.live_name_entry.get().strip() or "Windows-Node"
        self.default_label = name
        self.root.title(f"DConn — Privacy-Preserving BLE/Mesh App [{name}]")
        self._send_rpc({"op": "live_init", "label": name})

    def _toggle_live_online(self) -> None:
        if self.live_online:
            self.live_online = False
            self.live_online_var.set("Go Online (LAN & Multi-Window)")
            try:
                if self.udp_sock:
                    self.udp_sock.close()
            except Exception:
                pass
            self.udp_sock = None
            self.udp_port = 0
            self._append_text(self.live_net_log, "[NET] Went offline.")
            return

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind(("0.0.0.0", LAN_UDP_PORT))
        except OSError:
            # 2nd window on same PC binds an ephemeral port & registers in local peer table.
            sock.bind(("0.0.0.0", 0))
        self.udp_sock = sock
        self.udp_port = sock.getsockname()[1]
        self.live_online = True
        self.live_online_var.set(f"Online :{self.udp_port} (Click to Stop)")
        self._append_text(self.live_net_log, f"[NET] Listening for DConn v3 binary frames on UDP :{self.udp_port} + LAN :{LAN_UDP_PORT}")
        threading.Thread(target=self._udp_rx_loop, daemon=True).start()
        self._broadcast_live_announce()

    def _register_local_port(self, wire_id: str, label: str) -> list[tuple[str, int]]:
        """Maintains a tiny local-PC peer port registry so multiple GUI windows on Windows 11 find each other."""
        now = time.time()
        peers: list[tuple[str, int]] = []
        try:
            data = {}
            if os.path.exists(LOCAL_REGISTRY_PATH):
                with open(LOCAL_REGISTRY_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
            data = {k: v for k, v in data.items() if now - v.get("ts", 0) < 8.0}
            if self.live_online and self.udp_port:
                data[self.instance_id] = {"port": self.udp_port, "wire": wire_id, "label": label, "ts": now}
            with open(LOCAL_REGISTRY_PATH, "w", encoding="utf-8") as f:
                json.dump(data, f)
            for k, v in data.items():
                if k != self.instance_id and v.get("port"):
                    peers.append(("127.0.0.1", int(v["port"])))
        except Exception:
            pass
        return peers

    def _send_wire_frames_to_peers(self, frames_b64: list[str], target_wire: str | None = None) -> None:
        if not self.live_online or not self.udp_sock or not frames_b64:
            return
        targets: list[tuple[str, int]] = []
        if target_wire and target_wire in self.live_peers_net:
            targets.append(self.live_peers_net[target_wire]["addr"])
        else:
            seen_addrs = set()
            for info in self.live_peers_net.values():
                addr = info["addr"]
                if addr not in seen_addrs:
                    seen_addrs.add(addr)
                    targets.append(addr)
            for addr in self._register_local_port(self.live_state.get("wireID", ""), self.live_state.get("label", "")):
                if addr not in seen_addrs:
                    seen_addrs.add(addr)
                    targets.append(addr)
            if ("255.255.255.255", LAN_UDP_PORT) not in seen_addrs:
                targets.append(("255.255.255.255", LAN_UDP_PORT))
            if ("127.0.0.1", LAN_UDP_PORT) not in seen_addrs and self.udp_port != LAN_UDP_PORT:
                targets.append(("127.0.0.1", LAN_UDP_PORT))

        for b64 in frames_b64:
            raw = base64.b64decode(b64)
            # Send length-prefixed frame `[4B len BE][raw DConnPacket]` to match GATT & Android LAN bridge!
            framed = struct.pack(">I", len(raw)) + raw
            for addr in targets:
                try:
                    self.udp_sock.sendto(framed, addr)
                except OSError:
                    pass

    def _broadcast_live_announce(self) -> None:
        def on_done(resp: dict) -> None:
            self._send_wire_frames_to_peers(resp.get("outboundFramesB64", []))
        self._send_rpc({"op": "live_announce"}, on_done=on_done)

    def _live_beacon_tick(self) -> None:
        if self.live_online:
            self._register_local_port(self.live_state.get("wireID", ""), self.live_state.get("label", ""))
            self._broadcast_live_announce()
        self.root.after(2500, self._live_beacon_tick)

    def _udp_rx_loop(self) -> None:
        while self.live_online and self.udp_sock:
            try:
                data, addr = self.udp_sock.recvfrom(65535)
                if len(data) < 28:
                    continue
                if len(data) >= 4:
                    frame_len = struct.unpack(">I", data[:4])[0]
                    raw = data[4:4 + frame_len] if frame_len > 0 and len(data) >= 4 + frame_len else data
                else:
                    raw = data
                msg_type, sender_wire = _decode_wire_sender_and_type(raw)
                local_wire = self.live_state.get("wireID", "")
                if not sender_wire or sender_wire == local_wire:
                    continue
                self.live_peers_net[sender_wire] = {
                    "addr": addr,
                    "label": self.live_peers_net.get(sender_wire, {}).get("label") or f"Peer@{addr[0]}:{addr[1]}",
                    "last_seen": time.time(),
                }
                b64 = base64.b64encode(raw).decode("ascii")
                deg = max(1, len(self.live_peers_net))

                def on_rx_done(resp: dict, src_wire: str = sender_wire) -> None:
                    out = resp.get("outboundFramesB64", [])
                    if out:
                        self._send_wire_frames_to_peers(out)

                self._send_rpc({"op": "live_rx", "frameB64": b64, "neighborDegree": deg}, on_done=on_rx_done)
            except OSError:
                break
            except Exception:
                continue

    def _selected_live_peer(self) -> tuple[str | None, str | None]:
        """Returns (wireID, authenticated_fp_or_None) for the selected item in live_peers_list."""
        sel = self.live_peers_list.curselection()
        if not sel:
            return (None, None)
        text = self.live_peers_list.get(sel[0])
        wire = text.split("|")[0].strip()
        for p in self.live_state.get("peers", []):
            if p.get("wireID") == wire:
                return (wire, p.get("fp"))
        return (wire, None)

    def _live_pair_selected(self) -> None:
        wire, _ = self._selected_live_peer()
        if not wire:
            messagebox.showinfo("Pair Peer", "Select a discovered peer from the list first (or launch a 2nd window and click Go Online in both).")
            return
        self._send_rpc({"op": "live_pair", "peerWireId": wire}, on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", []), wire))

    def _live_verify_selected(self) -> None:
        wire, fp = self._selected_live_peer()
        if not fp:
            messagebox.showinfo("Verify OOB", "Pair with the selected peer via Noise XX first.")
            return
        self._send_rpc({"op": "live_verify", "peerFp": fp}, on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", []), wire))

    def _live_send_pub(self) -> None:
        text = self.live_pub_entry.get().strip()
        if not text:
            return
        self.live_pub_entry.delete(0, "end")
        self._send_rpc({"op": "live_pub", "text": text}, on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", [])))

    def _live_send_dm(self) -> None:
        text = self.live_dm_entry.get().strip()
        if not text:
            return
        wire, fp = self._selected_live_peer()
        if not fp:
            messagebox.showinfo("Encrypted Mode B DM", "Select a paired peer (click 'Pair Noise XX' first) before sending a Mode B encrypted DM.")
            return
        self.live_dm_entry.delete(0, "end")
        self._send_rpc({"op": "live_dm", "peerFp": fp, "text": text}, on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", []), wire))

    def _live_rotate(self) -> None:
        self._send_rpc({"op": "live_rotate", "seconds": 3600}, on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", [])))

    def _live_wipe(self) -> None:
        self.live_peers_net.clear()
        self._send_rpc({"op": "live_wipe"})

    def _refresh_live_views(self) -> None:
        s = self.live_state
        m = s.get("metrics", {})
        self.live_id_var.set(
            f"Label: {s.get('label')}\n"
            f"Epoch: {s.get('epoch')} | FP: {s.get('shortFp')}…\n"
            f"wireID: {s.get('wireID')}\n"
            f"ID(i,e): {s.get('appID')}…\n"
            f"Air Frames: {m.get('totalFrames', 0)} | Secret Leaks: {m.get('secretLeaks', 0)}"
        )

        # Populate live peer list combining authenticated peers & UDP beacons
        prev_sel = self._selected_live_peer()[0]
        self.live_peers_list.delete(0, "end")
        seen_wires = set()
        for p in s.get("peers", []):
            w = p["wireID"]
            seen_wires.add(w)
            self.live_peers_list.insert("end", f"{w} | AUTH ({p['trust']}) fp={p['shortFp']}…")
        for w, info in sorted(self.live_peers_net.items()):
            if w not in seen_wires:
                self.live_peers_list.insert("end", f"{w} | SEEN @ {info['addr'][0]}:{info['addr'][1]}")
        if prev_sel:
            for i in range(self.live_peers_list.size()):
                if self.live_peers_list.get(i).startswith(prev_sel):
                    self.live_peers_list.selection_set(i)
                    break

        pub_lines = [f"[{m['senderWire']}] (TTL {m['ttl']}) {m['content']}" for m in s.get("publicMessages", [])]
        self._replace_text(self.live_pub_log, "\n".join(pub_lines) + ("\n" if pub_lines else ""))

        dm_lines = [
            f"[{'OUT' if d['outgoing'] else 'IN '} | {d['state']}] {d['senderFp']}… -> {d['recipientFp']}…: {d['content']}"
            for d in s.get("privateMessages", [])
        ]
        self._replace_text(self.live_dm_log, "\n".join(dm_lines) + ("\n" if dm_lines else ""))

    # =========================================================================
    # STUDIO CUSTOM TOPOLOGY & INTERACTIVE GRAPH CANVAS
    # =========================================================================
    def _studio_add_node(self) -> None:
        name = self.new_node_entry.get().strip()
        if not name:
            return
        self.new_node_entry.delete(0, "end")
        self._send_rpc({"op": "add_node", "name": name})

    def _studio_link(self, connected: bool) -> None:
        a = self.edge_a_cb.get()
        b = self.edge_b_cb.get()
        if a and b and a != b:
            self._send_rpc({"op": "link", "a": a, "b": b, "connected": connected})

    def _studio_announce_selected(self) -> None:
        name = self.selected_node or self.msg_from_cb.get()
        if name:
            self._send_rpc({"op": "announce", "from": name})

    def _studio_remove_selected(self) -> None:
        name = self.selected_node or self.msg_from_cb.get()
        if name:
            self.node_positions.pop(name, None)
            if self.selected_node == name:
                self.selected_node = None
            self._send_rpc({"op": "remove_node", "name": name})

    def _studio_pair(self) -> None:
        a = self.msg_from_cb.get()
        b = self.msg_to_cb.get()
        if a and b and a != b:
            self._send_rpc({"op": "pair", "from": a, "to": b})

    def _studio_verify(self) -> None:
        a = self.msg_from_cb.get()
        b = self.msg_to_cb.get()
        if a and b and a != b:
            self._send_rpc({"op": "verify", "from": a, "to": b})

    def _studio_send_pub(self) -> None:
        sender = self.msg_from_cb.get()
        text = self.studio_msg_entry.get().strip()
        if sender and text:
            self.studio_msg_entry.delete(0, "end")
            self._send_rpc({"op": "pub", "from": sender, "text": text})

    def _studio_send_dm(self) -> None:
        sender = self.msg_from_cb.get()
        recipient = self.msg_to_cb.get()
        text = self.studio_msg_entry.get().strip()
        if sender and recipient and sender != recipient and text:
            self.studio_msg_entry.delete(0, "end")
            self._send_rpc({"op": "dm", "from": sender, "to": recipient, "text": text})

    def _layout_missing_nodes(self, names: list[str]) -> None:
        w = max(self.canvas.winfo_width(), 560)
        h = max(self.canvas.winfo_height(), 360)
        cx, cy = w / 2, h / 2
        radius = min(w, h) * 0.34
        for idx, name in enumerate(names):
            if name not in self.node_positions:
                angle = (2 * math.pi * idx) / max(len(names), 1) - math.pi / 2
                self.node_positions[name] = (cx + radius * math.cos(angle), cy + radius * math.sin(angle))

    def _redraw_graph(self) -> None:
        self.canvas.delete("all")
        nodes = self.sandbox_state.get("nodes", [])
        names = [n["name"] for n in nodes]
        self._layout_missing_nodes(names)

        # Draw Edges
        for edge in self.sandbox_state.get("edges", []):
            if len(edge) != 2:
                continue
            a, b = edge
            if a in self.node_positions and b in self.node_positions:
                x1, y1 = self.node_positions[a]
                x2, y2 = self.node_positions[b]
                self.canvas.create_line(x1, y1, x2, y2, fill="#475569", width=3)

        # Draw Nodes
        for n in nodes:
            name = n["name"]
            x, y = self.node_positions[name]
            r = 28
            if n.get("wiped"):
                fill = DANGER
            elif len(n.get("peers", [])) > 0:
                fill = SUCCESS
            else:
                fill = ACCENT_2
            outline = "#ffffff" if name == self.selected_node else "#0f172a"
            width = 3 if name == self.selected_node else 2
            self.canvas.create_oval(x - r, y - r, x + r, y + r, fill=fill, outline=outline, width=width)
            self.canvas.create_text(x, y, text=name[:10], fill="#ffffff", font=("Segoe UI", 9, "bold"))
            self.canvas.create_text(x, y + r + 11, text=f"wire:{n['wireID'][:8]}…", fill=FG_MUTED, font=("Consolas", 8))

    def _on_canvas_press(self, event) -> None:
        for name, (x, y) in self.node_positions.items():
            if (event.x - x) ** 2 + (event.y - y) ** 2 <= 32 ** 2:
                self.drag_node = name
                self.selected_node = name
                self._refresh_selected_node_banner()
                self._redraw_graph()
                return

    def _on_canvas_drag(self, event) -> None:
        if self.drag_node:
            self.node_positions[self.drag_node] = (event.x, event.y)
            self._redraw_graph()

    def _on_canvas_release(self, _event) -> None:
        self.drag_node = None

    def _refresh_selected_node_banner(self) -> None:
        target = next((n for n in self.sandbox_state.get("nodes", []) if n["name"] == self.selected_node), None)
        if not target:
            self.selected_node_var.set("Click any node on the graph to inspect its Dynamic Identity")
            return
        peers_txt = ", ".join(f"{p['shortFp']}…({p['trust']})" for p in target.get("peers", [])) or "none"
        self.selected_node_var.set(
            f"{target['name']} | Epoch={target['epoch']} | FP={target['shortFp']}…\n"
            f"wireID={target['wireID']} | ID(i,e)={target['appID']}… | Trusted={peers_txt}"
        )

    def _refresh_studio_views(self) -> None:
        nodes = self.sandbox_state.get("nodes", [])
        names = [n["name"] for n in nodes]
        for cb in (self.edge_a_cb, self.edge_b_cb, self.msg_from_cb, self.msg_to_cb):
            cur = cb.get()
            cb["values"] = names
            if cur in names:
                cb.set(cur)
            elif names:
                if cb in (self.edge_b_cb, self.msg_to_cb) and len(names) >= 2:
                    cb.set(names[-1])
                else:
                    cb.set(names[0])

        if not self.selected_node and names:
            self.selected_node = names[0]
        self._redraw_graph()
        self._refresh_selected_node_banner()

        events = self.sandbox_state.get("events", [])
        self._replace_text(self.studio_events_log, "\n".join(events) + ("\n" if events else ""))

        inbox_lines = []
        for n in nodes:
            inbox_lines.append(f"=== {n['name']} (wire={n['wireID']}, epoch={n['epoch']}) ===")
            for m in n.get("publicMessages", []):
                inbox_lines.append(f"  [Public TTL={m['ttl']}] {m['senderWire'][:8]}…: {m['content']}")
            for d in n.get("privateMessages", []):
                inbox_lines.append(f"  [Private {'TX' if d['outgoing'] else 'RX'} | {d['state']}] {d['senderFp']}… -> {d['recipientFp']}…: {d['content']}")
        self._replace_text(self.studio_inbox_log, "\n".join(inbox_lines) + "\n")

        m = self.sandbox_state.get("metrics", {})
        obs_lines = [
            f"Clock: {self.sandbox_state.get('clock', '')}",
            f"Metrics: frames={m.get('totalFrames', 0)} | distinctWireIDs={m.get('distinctWireIDs', 0)} | crossEpochMatchRate={m.get('crossEpochMatchRate', 0.0)} | exposedEdges={m.get('exposedNeighborEdges', 0)} | secretLeaks={m.get('secretLeaks', 0)}",
            "-" * 72,
        ]
        for c in self.sandbox_state.get("captures", []):
            obs_lines.append(f"#{c['index']} [{c['hop']}] {c['typeName']} {c['bytes']}B TTL={c['ttl']} src={c['senderWire'][:10]}… dst={c['recipientWire'][:10]}… leak={c['leak']}")
        self._replace_text(self.studio_obs_log, "\n".join(obs_lines) + "\n")

    @staticmethod
    def _append_text(widget: scrolledtext.ScrolledText, text: str) -> None:
        widget.configure(state="normal")
        widget.insert("end", text + "\n")
        widget.see("end")
        widget.configure(state="disabled")

    @staticmethod
    def _replace_text(widget: scrolledtext.ScrolledText, text: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", text)
        widget.configure(state="disabled")

    def _on_close(self) -> None:
        self.live_online = False
        try:
            if self.udp_sock:
                self.udp_sock.close()
        except Exception:
            pass
        try:
            if self.proc and self.proc.stdin and self.proc.poll() is None:
                self.proc.stdin.write(b'{"op":"quit"}\n')
                self.proc.stdin.flush()
                self.proc.terminate()
        except Exception:
            pass
        self.root.destroy()


def main() -> int:
    parser = argparse.ArgumentParser(description="DConn Windows 11 Desktop Application")
    parser.add_argument("--name", default="Prem-PC", help="Initial Live Device name")
    parser.add_argument("--self-test", action="store_true", help="Verify Tk UI construction and exit")
    args = parser.parse_args()

    root = tk.Tk()
    if args.self_test:
        root.withdraw()
    _app = DConnDesktopApp(root, node_name=args.name, headless_test=args.self_test)
    if args.self_test:
        root.update_idletasks()
        root.destroy()
        print("DCONN_WINDOWS_GUI_SELF_TEST_PASS")
        return 0
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

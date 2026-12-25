#!/usr/bin/env python3
"""
DConn Windows 11 Desktop Application
Modern privacy-first BLE/LAN Mesh UI backed by the Swift 6 `DConnApp --engine`.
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


# Design Tokens
BG_CANVAS = "#090e1a"
BG_SIDEBAR = "#0f172a"
BG_PANEL = "#111c33"
BG_CARD = "#172542"
BG_CARD_ALT = "#1e293b"
BG_INPUT = "#070b14"
BORDER_SUBTLE = "#243454"

FG_TEXT = "#f1f5f9"
FG_MUTED = "#94a3b8"
FG_DIM = "#64748b"

ACCENT = "#38bdf8"
ACCENT_HOVER = "#7dd3fc"
ACCENT_BG = "#0284c7"
INDIGO = "#6366f1"
SUCCESS = "#10b981"
WARN = "#f59e0b"
DANGER = "#ef4444"
DANGER_HOVER = "#dc2626"

LAN_UDP_PORT = 47891
LOCAL_REGISTRY_PATH = os.path.join(tempfile.gettempdir(), "dconn_live_peers.json")


def _decode_wire_sender_and_type(raw: bytes) -> tuple[int, str]:
    if len(raw) < 24:
        return (0, "")
    return (raw[1], raw[16:24].hex())


class FlatButton(tk.Button):
    """Clean borderless button with hover feedback."""

    def __init__(
        self,
        master,
        text: str = "",
        textvariable: tk.StringVar | None = None,
        command=None,
        bg: str = BG_CARD_ALT,
        fg: str = FG_TEXT,
        hover_bg: str = "#334155",
        font=("Segoe UI", 9, "bold"),
        padx: int = 12,
        pady: int = 7,
    ) -> None:
        self._base_bg = bg
        self._hover_bg = hover_bg
        kwargs = {
            "command": command,
            "bg": bg,
            "fg": fg,
            "activebackground": hover_bg,
            "activeforeground": fg,
            "relief": "flat",
            "bd": 0,
            "highlightthickness": 0,
            "cursor": "hand2",
            "font": font,
            "padx": padx,
            "pady": pady,
        }
        if textvariable is not None:
            kwargs["textvariable"] = textvariable
        else:
            kwargs["text"] = text
        super().__init__(master, **kwargs)
        self.bind("<Enter>", lambda _e: self.configure(bg=self._hover_bg))
        self.bind("<Leave>", lambda _e: self.configure(bg=self._base_bg))

    def set_palette(self, bg: str, hover_bg: str, fg: str | None = None) -> None:
        self._base_bg = bg
        self._hover_bg = hover_bg
        self.configure(bg=bg, activebackground=hover_bg)
        if fg is not None:
            self.configure(fg=fg, activeforeground=fg)


class ScrollableBubbles(tk.Frame):
    """Scrollable chat bubble container with mousewheel support and empty-state card."""

    def __init__(self, master, empty_title: str, empty_subtitle: str, bg: str = BG_INPUT) -> None:
        super().__init__(master, bg=bg)
        self._bg = bg
        self._empty_title = empty_title
        self._empty_subtitle = empty_subtitle
        self._rendered_signature = ""

        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, bg=bg)

        self._window_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.scrollbar.set)

        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")

        self.inner.bind("<Configure>", self._on_frame_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        self.canvas.bind("<Enter>", self._bind_wheel)
        self.canvas.bind("<Leave>", self._unbind_wheel)

        self._render_empty()

    def _on_frame_configure(self, _event) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event) -> None:
        self.canvas.itemconfigure(self._window_id, width=event.width)

    def _bind_wheel(self, _event) -> None:
        self.canvas.bind_all("<MouseWheel>", self._on_wheel)

    def _unbind_wheel(self, _event) -> None:
        self.canvas.unbind_all("<MouseWheel>")

    def _on_wheel(self, event) -> None:
        self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    def _clear(self) -> None:
        for child in self.inner.winfo_children():
            child.destroy()

    def _render_empty(self) -> None:
        self._clear()
        box = tk.Frame(self.inner, bg=BG_PANEL, padx=24, pady=20)
        box.pack(pady=48, padx=32)
        tk.Label(box, text=self._empty_title, bg=BG_PANEL, fg=FG_TEXT, font=("Segoe UI", 11, "bold")).pack()
        tk.Label(
            box,
            text=self._empty_subtitle,
            bg=BG_PANEL,
            fg=FG_MUTED,
            font=("Segoe UI", 9),
            wraplength=420,
            justify="center",
        ).pack(pady=(6, 0))

    def set_messages(self, items: list[dict]) -> None:
        sig = json.dumps(items, sort_keys=True)
        if sig == self._rendered_signature:
            return
        self._rendered_signature = sig

        if not items:
            self._render_empty()
            return

        self._clear()
        for item in items:
            outgoing = bool(item.get("outgoing", False))
            row = tk.Frame(self.inner, bg=self._bg)
            row.pack(fill="x", padx=12, pady=5)

            bubble_bg = ACCENT_BG if outgoing else BG_CARD
            meta_fg = "#bae6fd" if outgoing else FG_MUTED
            bubble = tk.Frame(row, bg=bubble_bg, padx=12, pady=8)
            bubble.pack(side="right" if outgoing else "left", anchor="e" if outgoing else "w")

            tk.Label(
                bubble,
                text=item.get("header", ""),
                bg=bubble_bg,
                fg=meta_fg,
                font=("Segoe UI", 8, "bold"),
            ).pack(anchor="w")
            tk.Label(
                bubble,
                text=item.get("body", ""),
                bg=bubble_bg,
                fg="#ffffff" if outgoing else FG_TEXT,
                font=("Segoe UI", 10),
                wraplength=460,
                justify="left",
            ).pack(anchor="w", pady=(2, 0))
            if item.get("footer"):
                tk.Label(
                    bubble,
                    text=item["footer"],
                    bg=bubble_bg,
                    fg=meta_fg,
                    font=("Segoe UI", 8),
                ).pack(anchor="e", pady=(3, 0))

        self.inner.update_idletasks()
        self.canvas.yview_moveto(1.0)


class DConnDesktopApp:
    def __init__(self, root: tk.Tk, node_name: str = "Prem-PC", headless_test: bool = False) -> None:
        self.root = root
        self.default_label = node_name
        self.root.title(f"DConn — Privacy-Preserving Mesh [{node_name}]")
        self.root.geometry("1280x840")
        self.root.minsize(1040, 700)
        self.root.configure(bg=BG_CANVAS)

        self.proc: subprocess.Popen | None = None
        self.req_lock = threading.Lock()
        self.ui_queue: queue.Queue[dict] = queue.Queue()

        self.sandbox_state: dict = {"nodes": [], "edges": [], "events": [], "captures": [], "metrics": {}}
        self.live_state: dict = {
            "label": node_name,
            "wireID": "-",
            "epoch": 0,
            "peers": [],
            "publicMessages": [],
            "privateMessages": [],
            "metrics": {},
        }

        self.node_positions: dict[str, tuple[float, float]] = {}
        self.drag_node: str | None = None
        self.selected_node: str | None = None

        self.live_online = False
        self.udp_sock: socket.socket | None = None
        self.udp_port: int = 0
        self.live_peers_net: dict[str, dict] = {}
        self.selected_live_wire: str | None = None
        self.instance_id = f"{os.getpid()}-{int(time.time() * 1000)}"
        self._active_view = "live"

        self._configure_styles()
        self._build_ui()

        if not headless_test:
            self.root.protocol("WM_DELETE_WINDOW", self._on_close)
            threading.Thread(target=self._start_swift_engine, daemon=True).start()
            self.root.after(80, self._process_ui_queue)
            self.root.after(2500, self._live_beacon_tick)

    def _configure_styles(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background=BG_CANVAS)
        style.configure("Panel.TFrame", background=BG_PANEL)
        style.configure("TScrollbar", background=BG_CARD, troughcolor=BG_INPUT, bordercolor=BG_INPUT, arrowcolor=FG_MUTED)
        style.configure("TCombobox", fieldbackground=BG_INPUT, background=BG_CARD, foreground=FG_TEXT, arrowcolor=ACCENT)
        style.configure("TNotebook", background=BG_PANEL, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG_CARD, foreground=FG_MUTED, padding=(14, 7), font=("Segoe UI", 9, "bold"))
        style.map("TNotebook.Tab", background=[("selected", ACCENT_BG)], foreground=[("selected", "#ffffff")])

    def _build_ui(self) -> None:
        # Top Navigation Header
        header = tk.Frame(self.root, bg=BG_SIDEBAR, height=60, padx=16)
        header.pack(fill="x")
        header.pack_propagate(False)

        brand = tk.Frame(header, bg=BG_SIDEBAR)
        brand.pack(side="left", pady=10)
        tk.Label(brand, text="DConn", bg=BG_SIDEBAR, fg=ACCENT, font=("Segoe UI", 16, "bold")).pack(side="left")
        tk.Label(brand, text="Privacy BLE & LAN Mesh", bg=BG_SIDEBAR, fg=FG_MUTED, font=("Segoe UI", 10)).pack(side="left", padx=(10, 14))

        self.engine_status_var = tk.StringVar(value="● Starting Swift 6 Engine...")
        self.engine_status_lbl = tk.Label(brand, textvariable=self.engine_status_var, bg=BG_SIDEBAR, fg=WARN, font=("Segoe UI", 9, "bold"))
        self.engine_status_lbl.pack(side="left")

        # Segmented Workspace Switcher
        nav = tk.Frame(header, bg=BG_INPUT, padx=4, pady=4)
        nav.pack(side="left", padx=28)
        self.nav_live_btn = FlatButton(
            nav, text="Live Messenger", command=lambda: self._switch_view("live"),
            bg=ACCENT_BG, fg="#ffffff", hover_bg=ACCENT_BG, padx=14, pady=5,
        )
        self.nav_live_btn.pack(side="left", padx=(0, 4))
        self.nav_studio_btn = FlatButton(
            nav, text="Mesh Topology Studio", command=lambda: self._switch_view("studio"),
            bg=BG_INPUT, fg=FG_MUTED, hover_bg=BG_CARD, padx=14, pady=5,
        )
        self.nav_studio_btn.pack(side="left")

        # Quick-launch 2nd window
        FlatButton(
            header, text="+ Launch 2nd Window", command=self._launch_second_window,
            bg=ACCENT, fg="#081020", hover_bg=ACCENT_HOVER, padx=14, pady=6,
        ).pack(side="right", pady=12)

        # Workspace Container
        self.workspace = tk.Frame(self.root, bg=BG_CANVAS, padx=14, pady=12)
        self.workspace.pack(fill="both", expand=True)

        self.live_frame = tk.Frame(self.workspace, bg=BG_CANVAS)
        self.studio_frame = tk.Frame(self.workspace, bg=BG_CANVAS)

        self._build_live_view()
        self._build_studio_view()
        self._switch_view("live")

    def _switch_view(self, view: str) -> None:
        self._active_view = view
        self.live_frame.pack_forget()
        self.studio_frame.pack_forget()
        if view == "live":
            self.live_frame.pack(fill="both", expand=True)
            self.nav_live_btn.set_palette(ACCENT_BG, ACCENT_BG, "#ffffff")
            self.nav_studio_btn.set_palette(BG_INPUT, BG_CARD, FG_MUTED)
        else:
            self.studio_frame.pack(fill="both", expand=True)
            self.nav_studio_btn.set_palette(ACCENT_BG, ACCENT_BG, "#ffffff")
            self.nav_live_btn.set_palette(BG_INPUT, BG_CARD, FG_MUTED)
            self.root.after(40, self._redraw_graph)

    # =========================================================================
    # VIEW 1: LIVE P2P MESSENGER (MULTI-WINDOW + WI-FI LAN + ANDROID)
    # =========================================================================
    def _build_live_view(self) -> None:
        # Left Sidebar: Identity + Controls + Peer Cards
        sidebar = tk.Frame(self.live_frame, bg=BG_PANEL, width=340, padx=12, pady=12)
        sidebar.pack(side="left", fill="y", padx=(0, 12))
        sidebar.pack_propagate(False)

        # Device Alias + Go Online Card
        top_card = tk.Frame(sidebar, bg=BG_CARD, padx=12, pady=12)
        top_card.pack(fill="x", pady=(0, 10))

        tk.Label(top_card, text="YOUR DEVICE", bg=BG_CARD, fg=ACCENT, font=("Segoe UI", 8, "bold")).pack(anchor="w")
        name_row = tk.Frame(top_card, bg=BG_CARD)
        name_row.pack(fill="x", pady=(6, 8))
        self.live_name_entry = tk.Entry(name_row, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", font=("Segoe UI", 10))
        self.live_name_entry.insert(0, self.default_label)
        self.live_name_entry.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 6))
        FlatButton(name_row, text="Save", command=self._live_apply_name, bg=BG_CARD_ALT, hover_bg="#334155", padx=10, pady=5).pack(side="left")

        self.live_online_var = tk.StringVar(value="Go Online (LAN & Multi-Window)")
        self.live_online_btn = FlatButton(
            top_card, textvariable=self.live_online_var, command=self._toggle_live_online,
            bg=ACCENT_BG, fg="#ffffff", hover_bg="#0369a1", pady=8,
        )
        self.live_online_btn.pack(fill="x", pady=(0, 8))

        self.live_id_var = tk.StringVar(value="Initializing ephemeral identity...")
        tk.Label(top_card, textvariable=self.live_id_var, bg=BG_CARD, fg=FG_MUTED, font=("Consolas", 8), justify="left").pack(anchor="w")

        id_actions = tk.Frame(top_card, bg=BG_CARD)
        id_actions.pack(fill="x", pady=(8, 0))
        FlatButton(id_actions, text="Rotate Epoch (+1h)", command=self._live_rotate, bg=BG_CARD_ALT, hover_bg="#334155", padx=8, pady=5).pack(side="left", fill="x", expand=True, padx=(0, 4))
        FlatButton(id_actions, text="Panic Wipe", command=self._live_wipe, bg=DANGER, fg="#ffffff", hover_bg=DANGER_HOVER, padx=8, pady=5).pack(side="left", fill="x", expand=True, padx=(4, 0))

        # Discovered Peers Header
        tk.Label(sidebar, text="NEARBY MESH PEERS", bg=BG_PANEL, fg=ACCENT, font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(4, 2))
        tk.Label(sidebar, text="Tap a peer to chat or pair via Noise XX", bg=BG_PANEL, fg=FG_DIM, font=("Segoe UI", 8)).pack(anchor="w", pady=(0, 6))

        # Scrollable Peer Cards Container
        self.peers_container = tk.Frame(sidebar, bg=BG_PANEL)
        self.peers_container.pack(fill="both", expand=True)
        self._render_live_peers_cards([])

        # Right Main Chat Area
        chat_area = tk.Frame(self.live_frame, bg=BG_PANEL, padx=12, pady=12)
        chat_area.pack(side="left", fill="both", expand=True)

        self.live_chat_tabs = ttk.Notebook(chat_area)
        self.live_chat_tabs.pack(fill="both", expand=True)

        # Public Mesh Tab
        t_pub = tk.Frame(self.live_chat_tabs, bg=BG_PANEL, padx=8, pady=8)
        self.live_chat_tabs.add(t_pub, text="  Public Mesh (Mode A)  ")
        self.live_pub_bubbles = ScrollableBubbles(
            t_pub,
            empty_title="Public Mesh Room",
            empty_subtitle="Broadcasts are visible to all nearby DConn devices (Windows & Android) and hop across relays without exposing permanent keys.",
        )
        self.live_pub_bubbles.pack(fill="both", expand=True, pady=(0, 10))
        pub_comp = tk.Frame(t_pub, bg=BG_CARD, padx=8, pady=6)
        pub_comp.pack(fill="x")
        self.live_pub_entry = tk.Entry(pub_comp, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", font=("Segoe UI", 10))
        self.live_pub_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        self.live_pub_entry.bind("<Return>", lambda _e: self._live_send_pub())
        FlatButton(pub_comp, text="Broadcast", command=self._live_send_pub, bg=ACCENT_BG, fg="#ffffff", hover_bg="#0369a1", padx=16, pady=6).pack(side="left")

        # Private P2P Tab
        t_dm = tk.Frame(self.live_chat_tabs, bg=BG_PANEL, padx=8, pady=8)
        self.live_chat_tabs.add(t_dm, text="  Private P2P (Mode B Noise XX)  ")

        self.dm_banner_var = tk.StringVar(value="Select a peer on the left and click Pair to start an end-to-end encrypted Noise XX chat")
        dm_banner = tk.Frame(t_dm, bg=BG_CARD, padx=10, pady=7)
        dm_banner.pack(fill="x", pady=(0, 8))
        tk.Label(dm_banner, textvariable=self.dm_banner_var, bg=BG_CARD, fg=ACCENT, font=("Segoe UI", 9, "bold")).pack(anchor="w")

        self.live_dm_bubbles = ScrollableBubbles(
            t_dm,
            empty_title="End-to-End Encrypted Private Chat",
            empty_subtitle="Messages are encrypted with Noise XX (X25519 + ChaCha20-Poly1305) and bound to session IdentityTransitionProofs.",
        )
        self.live_dm_bubbles.pack(fill="both", expand=True, pady=(0, 10))
        dm_comp = tk.Frame(t_dm, bg=BG_CARD, padx=8, pady=6)
        dm_comp.pack(fill="x")
        self.live_dm_entry = tk.Entry(dm_comp, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", font=("Segoe UI", 10))
        self.live_dm_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        self.live_dm_entry.bind("<Return>", lambda _e: self._live_send_dm())
        FlatButton(dm_comp, text="Send Encrypted", command=self._live_send_dm, bg=INDIGO, fg="#ffffff", hover_bg="#4f46e5", padx=16, pady=6).pack(side="left")

        # Network & Privacy Log Tab
        t_log = tk.Frame(self.live_chat_tabs, bg=BG_PANEL, padx=8, pady=8)
        self.live_chat_tabs.add(t_log, text="  Network & Privacy Log  ")
        self.live_net_log = scrolledtext.ScrolledText(t_log, bg=BG_INPUT, fg="#cbd5e1", font=("Consolas", 9), relief="flat", state="disabled", wrap="word")
        self.live_net_log.pack(fill="both", expand=True)

    # =========================================================================
    # VIEW 2: CUSTOM MESH TOPOLOGY STUDIO (INTERACTIVE GRAPH)
    # =========================================================================
    def _build_studio_view(self) -> None:
        ctrl = tk.Frame(self.studio_frame, bg=BG_PANEL, padx=12, pady=10)
        ctrl.pack(fill="x", pady=(0, 10))

        tk.Label(ctrl, text="Add Node:", bg=BG_PANEL, fg=FG_MUTED, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.new_node_entry = tk.Entry(ctrl, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", width=14, font=("Segoe UI", 10))
        self.new_node_entry.pack(side="left", padx=6, ipady=4)
        self.new_node_entry.bind("<Return>", lambda _e: self._studio_add_node())
        FlatButton(ctrl, text="+ Add", command=self._studio_add_node, bg=ACCENT_BG, fg="#ffffff", hover_bg="#0369a1", padx=10, pady=5).pack(side="left", padx=(0, 14))

        tk.Label(ctrl, text="Link:", bg=BG_PANEL, fg=FG_MUTED, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.edge_a_cb = ttk.Combobox(ctrl, state="readonly", width=11)
        self.edge_a_cb.pack(side="left", padx=4)
        self.edge_b_cb = ttk.Combobox(ctrl, state="readonly", width=11)
        self.edge_b_cb.pack(side="left", padx=4)
        FlatButton(ctrl, text="Connect", command=lambda: self._studio_link(True), bg=BG_CARD_ALT, hover_bg="#334155", padx=10, pady=5).pack(side="left", padx=2)
        FlatButton(ctrl, text="Disconnect", command=lambda: self._studio_link(False), bg=BG_CARD_ALT, hover_bg="#334155", padx=10, pady=5).pack(side="left", padx=(2, 14))

        FlatButton(ctrl, text="Rotate Epoch (+1h)", command=lambda: self._send_rpc({"op": "rotate", "seconds": 3600}), bg=BG_CARD_ALT, hover_bg="#334155", padx=10, pady=5).pack(side="left", padx=3)
        FlatButton(ctrl, text="Reset", command=lambda: self._send_rpc({"op": "reset"}), bg=BG_CARD_ALT, hover_bg="#334155", padx=10, pady=5).pack(side="right", padx=3)

        split = tk.Frame(self.studio_frame, bg=BG_CANVAS)
        split.pack(fill="both", expand=True)

        left = tk.Frame(split, bg=BG_PANEL, padx=10, pady=10)
        left.pack(side="left", fill="both", expand=True, padx=(0, 10))

        legend = tk.Frame(left, bg=BG_PANEL)
        legend.pack(fill="x", pady=(0, 6))
        tk.Label(legend, text="Drag nodes to arrange • Click a node to inspect", bg=BG_PANEL, fg=FG_MUTED, font=("Segoe UI", 8)).pack(side="left")
        tk.Label(legend, text="● Paired   ● Online   ● Wiped", bg=BG_PANEL, fg=SUCCESS, font=("Segoe UI", 8, "bold")).pack(side="right")

        self.canvas = tk.Canvas(left, bg=BG_INPUT, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<ButtonPress-1>", self._on_canvas_press)
        self.canvas.bind("<B1-Motion>", self._on_canvas_drag)
        self.canvas.bind("<ButtonRelease-1>", self._on_canvas_release)

        sel_bar = tk.Frame(left, bg=BG_CARD, padx=10, pady=8)
        sel_bar.pack(fill="x", pady=(8, 0))
        self.selected_node_var = tk.StringVar(value="Click any node on the graph to inspect its Dynamic Identity")
        tk.Label(sel_bar, textvariable=self.selected_node_var, bg=BG_CARD, fg=FG_TEXT, font=("Consolas", 9), justify="left").pack(side="left", fill="x", expand=True)
        FlatButton(sel_bar, text="AnnounceV2", command=self._studio_announce_selected, bg=BG_CARD_ALT, hover_bg="#334155", padx=10, pady=5).pack(side="right", padx=4)
        FlatButton(sel_bar, text="Wipe & Remove", command=self._studio_remove_selected, bg=DANGER, fg="#ffffff", hover_bg=DANGER_HOVER, padx=10, pady=5).pack(side="right", padx=4)

        right = tk.Frame(split, bg=BG_PANEL, width=480, padx=10, pady=10)
        right.pack(side="left", fill="both")
        right.pack_propagate(False)

        msg_box = tk.Frame(right, bg=BG_CARD, padx=10, pady=10)
        msg_box.pack(fill="x", pady=(0, 8))
        tk.Label(msg_box, text="MULTI-HOP MESSAGING", bg=BG_CARD, fg=ACCENT, font=("Segoe UI", 8, "bold")).pack(anchor="w")

        route_row = tk.Frame(msg_box, bg=BG_CARD)
        route_row.pack(fill="x", pady=6)
        tk.Label(route_row, text="From:", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9)).pack(side="left")
        self.msg_from_cb = ttk.Combobox(route_row, state="readonly", width=11)
        self.msg_from_cb.pack(side="left", padx=4)
        tk.Label(route_row, text="To:", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9)).pack(side="left", padx=(6, 0))
        self.msg_to_cb = ttk.Combobox(route_row, state="readonly", width=11)
        self.msg_to_cb.pack(side="left", padx=4)
        FlatButton(route_row, text="Pair XX", command=self._studio_pair, bg=ACCENT_BG, fg="#ffffff", hover_bg="#0369a1", padx=10, pady=4).pack(side="left", padx=4)
        FlatButton(route_row, text="OOB", command=self._studio_verify, bg=BG_CARD_ALT, hover_bg="#334155", padx=8, pady=4).pack(side="left")

        txt_row = tk.Frame(msg_box, bg=BG_CARD)
        txt_row.pack(fill="x")
        self.studio_msg_entry = tk.Entry(txt_row, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", font=("Segoe UI", 10))
        self.studio_msg_entry.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 6))
        self.studio_msg_entry.bind("<Return>", lambda _e: self._studio_send_dm())
        FlatButton(txt_row, text="Broadcast (A)", command=self._studio_send_pub, bg=BG_CARD_ALT, hover_bg="#334155", padx=10, pady=5).pack(side="left", padx=2)
        FlatButton(txt_row, text="Encrypt DM (B)", command=self._studio_send_dm, bg=INDIGO, fg="#ffffff", hover_bg="#4f46e5", padx=10, pady=5).pack(side="left", padx=2)

        sub_tabs = ttk.Notebook(right)
        sub_tabs.pack(fill="both", expand=True)

        t_ev = tk.Frame(sub_tabs, bg=BG_PANEL, padx=4, pady=4)
        sub_tabs.add(t_ev, text="Hop Log")
        self.studio_events_log = scrolledtext.ScrolledText(t_ev, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9), relief="flat", state="disabled", wrap="word")
        self.studio_events_log.pack(fill="both", expand=True)

        t_in = tk.Frame(sub_tabs, bg=BG_PANEL, padx=4, pady=4)
        sub_tabs.add(t_in, text="Inboxes")
        self.studio_inbox_log = scrolledtext.ScrolledText(t_in, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9), relief="flat", state="disabled", wrap="word")
        self.studio_inbox_log.pack(fill="both", expand=True)

        t_ob = tk.Frame(sub_tabs, bg=BG_PANEL, padx=4, pady=4)
        sub_tabs.add(t_ob, text="Observer")
        self.studio_obs_log = scrolledtext.ScrolledText(t_ob, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9), relief="flat", state="disabled", wrap="word")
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
            'if [ ! -x "$BIN_DIR/DConnApp" ] || [ DConn/App/DConnEngineRunner.swift -nt "$BIN_DIR/DConnApp" ] || [ DConn/App/DConnApp.swift -nt "$BIN_DIR/DConnApp" ]; then\n'
            '  swift build --scratch-path "$HOME/.cache/dconn-wsl-build" --product DConnApp >&2\n'
            '  BIN_DIR=$(swift build --scratch-path "$HOME/.cache/dconn-wsl-build" --show-bin-path)\n'
            'fi\n'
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
                self.engine_status_var.set("● Swift 6 Engine Ready")
                self.engine_status_lbl.configure(foreground=SUCCESS)
            elif kind == "engine_error":
                self.engine_status_var.set(f"● Error: {item.get('error')}")
                self.engine_status_lbl.configure(foreground=DANGER)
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
        idx = len(self.live_peers_net) + 2
        subprocess.Popen([sys.executable, os.path.abspath(__file__), "--name", f"Device-{idx}"])

    def _live_apply_name(self) -> None:
        name = self.live_name_entry.get().strip() or "Windows-Node"
        self.default_label = name
        self.root.title(f"DConn — Privacy-Preserving Mesh [{name}]")
        self._send_rpc({"op": "live_init", "label": name})

    def _toggle_live_online(self) -> None:
        if self.live_online:
            self.live_online = False
            self.live_online_var.set("Go Online (LAN & Multi-Window)")
            self.live_online_btn.set_palette(ACCENT_BG, "#0369a1", "#ffffff")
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
            sock.bind(("0.0.0.0", 0))
        self.udp_sock = sock
        self.udp_port = sock.getsockname()[1]
        self.live_online = True
        self.live_online_var.set(f"● Online :{self.udp_port} (Click to Stop)")
        self.live_online_btn.set_palette(SUCCESS, "#059669", "#042f2e")
        self._append_text(self.live_net_log, f"[NET] Listening for DConn v3 frames on UDP :{self.udp_port} + LAN :{LAN_UDP_PORT}")
        threading.Thread(target=self._udp_rx_loop, daemon=True).start()
        self._broadcast_live_announce()

    def _register_local_port(self, wire_id: str, label: str) -> list[tuple[str, int]]:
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
            framed = struct.pack(">I", len(raw)) + raw
            for addr in targets:
                try:
                    self.udp_sock.sendto(framed, addr)
                except OSError:
                    pass

    def _broadcast_live_announce(self) -> None:
        self._send_rpc({"op": "live_announce"}, on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", [])))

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
                frame_len = struct.unpack(">I", data[:4])[0]
                raw = data[4:4 + frame_len] if frame_len > 0 and len(data) >= 4 + frame_len else data
                _, sender_wire = _decode_wire_sender_and_type(raw)
                local_wire = self.live_state.get("wireID", "")
                if not sender_wire or sender_wire == local_wire:
                    continue
                self.live_peers_net[sender_wire] = {
                    "addr": addr,
                    "last_seen": time.time(),
                }
                b64 = base64.b64encode(raw).decode("ascii")
                deg = max(1, len(self.live_peers_net))
                self._send_rpc(
                    {"op": "live_rx", "frameB64": b64, "neighborDegree": deg},
                    on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", [])),
                )
            except OSError:
                break
            except Exception:
                continue

    def _select_live_peer(self, wire_id: str) -> None:
        self.selected_live_wire = wire_id
        self._refresh_live_views()

    def _live_pair_peer(self, wire_id: str) -> None:
        self.selected_live_wire = wire_id
        self._send_rpc({"op": "live_pair", "peerWireId": wire_id}, on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", []), wire_id))

    def _live_verify_peer(self, wire_id: str, fp: str) -> None:
        self.selected_live_wire = wire_id
        self._send_rpc({"op": "live_verify", "peerFp": fp}, on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", []), wire_id))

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
        fp = None
        for p in self.live_state.get("peers", []):
            if p.get("wireID") == self.selected_live_wire:
                fp = p.get("fp")
                break
        if not fp:
            messagebox.showinfo("Encrypted Mode B DM", "Click 'Pair' on a discovered peer card first to establish a Noise XX session.")
            return
        self.live_dm_entry.delete(0, "end")
        self._send_rpc({"op": "live_dm", "peerFp": fp, "text": text}, on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", []), self.selected_live_wire))

    def _live_rotate(self) -> None:
        self._send_rpc({"op": "live_rotate", "seconds": 3600}, on_done=lambda r: self._send_wire_frames_to_peers(r.get("outboundFramesB64", [])))

    def _live_wipe(self) -> None:
        if not messagebox.askyesno("Confirm Panic Wipe", "Zeroize this device's root secret Ki, static keys, and peer continuity state?"):
            return
        self.live_peers_net.clear()
        self.selected_live_wire = None
        self._send_rpc({"op": "live_wipe"})

    def _render_live_peers_cards(self, cards: list[dict]) -> None:
        for child in self.peers_container.winfo_children():
            child.destroy()

        if not cards:
            empty = tk.Frame(self.peers_container, bg=BG_CARD, padx=12, pady=16)
            empty.pack(fill="x", pady=6)
            tk.Label(empty, text="No peers discovered yet", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
            tk.Label(
                empty,
                text="Click 'Go Online' here, then '+ Launch 2nd Window' (or start Wi-Fi LAN on Android) to discover peers automatically.",
                bg=BG_CARD,
                fg=FG_MUTED,
                font=("Segoe UI", 8),
                wraplength=280,
                justify="left",
            ).pack(anchor="w", pady=(4, 0))
            return

        for p in cards:
            w = p["wireID"]
            is_sel = w == self.selected_live_wire
            card_bg = "#1e3a5f" if is_sel else BG_CARD
            card = tk.Frame(self.peers_container, bg=card_bg, padx=10, pady=8, cursor="hand2")
            card.pack(fill="x", pady=4)
            card.bind("<Button-1>", lambda _e, wid=w: self._select_live_peer(wid))

            top = tk.Frame(card, bg=card_bg)
            top.pack(fill="x")
            dot_color = SUCCESS if p["authed"] else WARN
            tk.Label(top, text="●", bg=card_bg, fg=dot_color, font=("Segoe UI", 10)).pack(side="left")
            tk.Label(top, text=f"{w[:12]}…", bg=card_bg, fg=FG_TEXT, font=("Consolas", 9, "bold")).pack(side="left", padx=(4, 0))
            tk.Label(top, text=p["badge"], bg=card_bg, fg=dot_color, font=("Segoe UI", 8, "bold")).pack(side="right")

            tk.Label(card, text=p["sub"], bg=card_bg, fg=FG_MUTED, font=("Segoe UI", 8)).pack(anchor="w", pady=(2, 6))

            btns = tk.Frame(card, bg=card_bg)
            btns.pack(fill="x")
            if not p["authed"]:
                FlatButton(btns, text="Pair Noise XX", command=lambda wid=w: self._live_pair_peer(wid), bg=ACCENT_BG, fg="#ffffff", hover_bg="#0369a1", padx=8, pady=3, font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 4))
            else:
                FlatButton(btns, text="Chat", command=lambda wid=w: (self._select_live_peer(wid), self.live_chat_tabs.select(1)), bg=INDIGO, fg="#ffffff", hover_bg="#4f46e5", padx=8, pady=3, font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 4))
                FlatButton(btns, text="Verify OOB", command=lambda wid=w, fp=p["fp"]: self._live_verify_peer(wid, fp), bg=BG_CARD_ALT, hover_bg="#334155", padx=8, pady=3, font=("Segoe UI", 8, "bold")).pack(side="left")

    def _refresh_live_views(self) -> None:
        s = self.live_state
        m = s.get("metrics", {})
        self.live_id_var.set(
            f"Epoch {s.get('epoch')} • FP {s.get('shortFp')}…\n"
            f"wireID {s.get('wireID')}\n"
            f"Frames {m.get('totalFrames', 0)} • Key Leaks {m.get('secretLeaks', 0)}"
        )

        cards: list[dict] = []
        seen_wires = set()
        for p in s.get("peers", []):
            w = p["wireID"]
            seen_wires.add(w)
            cards.append({
                "wireID": w,
                "fp": p["fp"],
                "authed": True,
                "badge": p["trust"],
                "sub": f"Authenticated fp={p['shortFp']}…",
            })
        for w, info in sorted(self.live_peers_net.items()):
            if w not in seen_wires:
                cards.append({
                    "wireID": w,
                    "fp": "",
                    "authed": False,
                    "badge": "Seen",
                    "sub": f"UDP {info['addr'][0]}:{info['addr'][1]}",
                })
        if not self.selected_live_wire and cards:
            self.selected_live_wire = cards[0]["wireID"]

        self._render_live_peers_cards(cards)

        sel_auth = next((p for p in s.get("peers", []) if p.get("wireID") == self.selected_live_wire), None)
        if sel_auth:
            self.dm_banner_var.set(f"Encrypted with {sel_auth['wireID']} ({sel_auth['trust']}) • fp={sel_auth['shortFp']}…")
        elif self.selected_live_wire:
            self.dm_banner_var.set(f"Selected {self.selected_live_wire} — click 'Pair Noise XX' on the card to enable E2E encryption")
        else:
            self.dm_banner_var.set("Select a peer on the left and click Pair to start an end-to-end encrypted Noise XX chat")

        local_wire = s.get("wireID", "")
        pub_items = [
            {
                "outgoing": m_item["senderWire"] == local_wire,
                "header": f"{'You' if m_item['senderWire'] == local_wire else m_item['senderWire'][:10] + '…'}",
                "body": m_item["content"],
                "footer": f"TTL {m_item['ttl']}",
            }
            for m_item in s.get("publicMessages", [])
        ]
        self.live_pub_bubbles.set_messages(pub_items)

        dm_items = [
            {
                "outgoing": bool(d["outgoing"]),
                "header": f"{'Encrypted TX' if d['outgoing'] else 'Decrypted RX'} • {d['senderFp']}…",
                "body": d["content"],
                "footer": d["state"],
            }
            for d in s.get("privateMessages", [])
        ]
        self.live_dm_bubbles.set_messages(dm_items)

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
        a, b = self.edge_a_cb.get(), self.edge_b_cb.get()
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
        a, b = self.msg_from_cb.get(), self.msg_to_cb.get()
        if a and b and a != b:
            self._send_rpc({"op": "pair", "from": a, "to": b})

    def _studio_verify(self) -> None:
        a, b = self.msg_from_cb.get(), self.msg_to_cb.get()
        if a and b and a != b:
            self._send_rpc({"op": "verify", "from": a, "to": b})

    def _studio_send_pub(self) -> None:
        sender = self.msg_from_cb.get()
        text = self.studio_msg_entry.get().strip()
        if sender and text:
            self.studio_msg_entry.delete(0, "end")
            self._send_rpc({"op": "pub", "from": sender, "text": text})

    def _studio_send_dm(self) -> None:
        sender, recipient = self.msg_from_cb.get(), self.msg_to_cb.get()
        text = self.studio_msg_entry.get().strip()
        if sender and recipient and sender != recipient and text:
            self.studio_msg_entry.delete(0, "end")
            self._send_rpc({"op": "dm", "from": sender, "to": recipient, "text": text})

    def _layout_missing_nodes(self, names: list[str]) -> None:
        w = max(self.canvas.winfo_width(), 580)
        h = max(self.canvas.winfo_height(), 380)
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

        for edge in self.sandbox_state.get("edges", []):
            if len(edge) != 2:
                continue
            a, b = edge
            if a in self.node_positions and b in self.node_positions:
                x1, y1 = self.node_positions[a]
                x2, y2 = self.node_positions[b]
                self.canvas.create_line(x1, y1, x2, y2, fill="#38bdf8", width=2, stipple="gray50")

        for n in nodes:
            name = n["name"]
            x, y = self.node_positions[name]
            r = 28
            fill = DANGER if n.get("wiped") else (SUCCESS if len(n.get("peers", [])) > 0 else INDIGO)
            if name == self.selected_node:
                self.canvas.create_oval(x - r - 5, y - r - 5, x + r + 5, y + r + 5, outline=ACCENT, width=2)
            self.canvas.create_oval(x - r, y - r, x + r, y + r, fill=fill, outline="#0f172a", width=2)
            self.canvas.create_text(x, y, text=name[:10], fill="#ffffff", font=("Segoe UI", 9, "bold"))
            self.canvas.create_text(x, y + r + 12, text=f"{n['wireID'][:8]}…", fill=FG_MUTED, font=("Consolas", 8))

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
            f"wireID={target['wireID']} | Trusted={peers_txt}"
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
                cb.set(names[-1] if cb in (self.edge_b_cb, self.msg_to_cb) and len(names) >= 2 else names[0])

        if not self.selected_node and names:
            self.selected_node = names[0]
        self._redraw_graph()
        self._refresh_selected_node_banner()

        events = self.sandbox_state.get("events", [])
        self._replace_text(self.studio_events_log, "\n".join(events) + ("\n" if events else ""))

        inbox_lines = []
        for n in nodes:
            inbox_lines.append(f"=== {n['name']} (wire={n['wireID']}, epoch={n['epoch']}) ===")
            for m_item in n.get("publicMessages", []):
                inbox_lines.append(f"  [Public TTL={m_item['ttl']}] {m_item['senderWire'][:8]}…: {m_item['content']}")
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

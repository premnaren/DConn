#!/usr/bin/env python3
"""
DConn Windows 11 Desktop GUI
Drives the real Swift 6 `DConnApp --interactive` mesh engine inside WSL 2 (Ubuntu)
over stdin/stdout, providing a native Windows desktop interface for:
- Mode A: Public Mesh Broadcast
- Mode B: Private P2P Encrypted Messaging (Noise XX)
- Dynamic Identity & Epoch Rotation Inspector
- Passive Air-Frame Observer & Leak Metrics
"""

import argparse
import os
import queue
import re
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import scrolledtext, ttk


BG_DARK = "#0f172a"
BG_PANEL = "#1e293b"
BG_INPUT = "#0b1220"
FG_TEXT = "#e2e8f0"
FG_MUTED = "#94a3b8"
ACCENT = "#38bdf8"
SUCCESS = "#22c55e"
WARN = "#f59e0b"
DANGER = "#ef4444"


class DConnDesktopApp:
    def __init__(self, root: tk.Tk, headless_test: bool = False) -> None:
        self.root = root
        self.root.title("DConn — Privacy-Preserving BLE Mesh Desktop Console (Swift 6 Core)")
        self.root.geometry("1180x760")
        self.root.minsize(980, 660)
        self.root.configure(bg=BG_DARK)

        self.proc: subprocess.Popen | None = None
        self.output_queue: queue.Queue[str] = queue.Queue()
        self.link_up = True
        self.capture_mode: str | None = None
        self.capture_buffer: list[str] = []

        self._configure_styles()
        self._build_ui()

        if not headless_test:
            self.root.protocol("WM_DELETE_WINDOW", self._on_close)
            self._start_backend()
            self.root.after(100, self._poll_output)

    def _configure_styles(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background=BG_DARK)
        style.configure("Panel.TFrame", background=BG_PANEL)
        style.configure("TLabel", background=BG_DARK, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("Panel.TLabel", background=BG_PANEL, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("Title.TLabel", background=BG_DARK, foreground=ACCENT, font=("Segoe UI", 14, "bold"))
        style.configure("Header.TLabel", background=BG_PANEL, foreground=ACCENT, font=("Segoe UI", 11, "bold"))
        style.configure("Muted.TLabel", background=BG_PANEL, foreground=FG_MUTED, font=("Segoe UI", 9))
        style.configure("TNotebook", background=BG_DARK, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG_PANEL, foreground=FG_TEXT, padding=(14, 7), font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", ACCENT)], foreground=[("selected", "#0f172a")])
        style.configure("Accent.TButton", background=ACCENT, foreground="#0f172a", font=("Segoe UI", 9, "bold"), padding=(10, 6))
        style.configure("Action.TButton", background="#334155", foreground=FG_TEXT, font=("Segoe UI", 9, "bold"), padding=(10, 6))
        style.configure("Danger.TButton", background=DANGER, foreground="#ffffff", font=("Segoe UI", 9, "bold"), padding=(10, 6))

    def _build_ui(self) -> None:
        # Top Toolbar
        top = ttk.Frame(self.root, padding=(12, 10))
        top.pack(fill="x")

        ttk.Label(top, text="DConn Mesh Console", style="Title.TLabel").pack(side="left")
        self.engine_status_var = tk.StringVar(value="Starting Swift 6 Engine...")
        ttk.Label(top, textvariable=self.engine_status_var, foreground=WARN, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(14, 0))

        btns = ttk.Frame(top)
        btns.pack(side="right")
        ttk.Button(btns, text="Pair Alice <-> Charlie", style="Accent.TButton", command=lambda: self._send_cmd("pair")).pack(side="left", padx=4)
        ttk.Button(btns, text="Rotate Epoch (+1h)", style="Action.TButton", command=lambda: self._send_cmd("rotate")).pack(side="left", padx=4)
        ttk.Button(btns, text="Verify OOB", style="Action.TButton", command=lambda: self._send_cmd("verify")).pack(side="left", padx=4)
        self.link_btn_var = tk.StringVar(value="Link: UP (Toggle)")
        ttk.Button(btns, textvariable=self.link_btn_var, style="Action.TButton", command=self._toggle_link).pack(side="left", padx=4)
        ttk.Button(btns, text="Run Demo", style="Action.TButton", command=lambda: self._send_cmd("demo")).pack(side="left", padx=4)

        # Main Split
        main = ttk.Frame(self.root, padding=(12, 0, 12, 8))
        main.pack(fill="both", expand=True)

        # Left Panel: Node Identities
        left = ttk.Frame(main, style="Panel.TFrame", padding=12, width=330)
        left.pack(side="left", fill="y", padx=(0, 10))
        left.pack_propagate(False)

        ttk.Label(left, text="Dynamic Node Identities", style="Header.TLabel").pack(anchor="w")
        ttk.Label(left, text="Topology: Alice <-> BobRelay <-> Charlie", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))

        self.node_vars: dict[str, tk.StringVar] = {}
        for name in ("Alice", "Bob(Relay)", "Charlie"):
            card = tk.Frame(left, bg=BG_INPUT, bd=1, relief="solid", padx=8, pady=6)
            card.pack(fill="x", pady=5)
            tk.Label(card, text=name, bg=BG_INPUT, fg=ACCENT, font=("Segoe UI", 10, "bold")).pack(anchor="w")
            var = tk.StringVar(value="Waiting for engine...")
            self.node_vars[name] = var
            tk.Label(card, textvariable=var, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 8), justify="left", wraplength=290).pack(anchor="w", pady=(2, 0))

        row_actions = ttk.Frame(left, style="Panel.TFrame")
        row_actions.pack(fill="x", pady=(10, 4))
        ttk.Button(row_actions, text="Refresh Status", style="Action.TButton", command=lambda: self._send_cmd("status")).pack(side="left", fill="x", expand=True, padx=(0, 4))
        ttk.Button(row_actions, text="Emit AnnounceV2", style="Action.TButton", command=lambda: self._send_cmd("announce")).pack(side="left", fill="x", expand=True, padx=(4, 0))

        wipe_row = ttk.Frame(left, style="Panel.TFrame")
        wipe_row.pack(fill="x", pady=(4, 0))
        ttk.Button(wipe_row, text="Wipe Alice", style="Danger.TButton", command=lambda: self._send_cmd("wipe alice")).pack(side="left", fill="x", expand=True, padx=(0, 4))
        ttk.Button(wipe_row, text="Wipe Charlie", style="Danger.TButton", command=lambda: self._send_cmd("wipe charlie")).pack(side="left", fill="x", expand=True, padx=(4, 0))

        # Right Panel: Tabs
        right = ttk.Frame(main)
        right.pack(side="left", fill="both", expand=True)

        notebook = ttk.Notebook(right)
        notebook.pack(fill="both", expand=True)

        # Tab 1: Mode A Public Mesh
        tab_pub = ttk.Frame(notebook, style="Panel.TFrame", padding=12)
        notebook.add(tab_pub, text="Mode A: Public Mesh")

        pub_bar = ttk.Frame(tab_pub, style="Panel.TFrame")
        pub_bar.pack(fill="x", pady=(0, 8))
        ttk.Label(pub_bar, text="Sender:", style="Panel.TLabel").pack(side="left")
        self.pub_sender = ttk.Combobox(pub_bar, values=["alice", "bob", "charlie"], state="readonly", width=10)
        self.pub_sender.set("alice")
        self.pub_sender.pack(side="left", padx=6)
        self.pub_entry = tk.Entry(pub_bar, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, font=("Segoe UI", 10))
        self.pub_entry.pack(side="left", fill="x", expand=True, padx=6)
        self.pub_entry.bind("<Return>", lambda _e: self._send_public())
        ttk.Button(pub_bar, text="Broadcast", style="Accent.TButton", command=self._send_public).pack(side="left")

        self.pub_log = scrolledtext.ScrolledText(tab_pub, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9), wrap="word", state="disabled")
        self.pub_log.pack(fill="both", expand=True)

        # Tab 2: Mode B Private P2P
        tab_dm = ttk.Frame(notebook, style="Panel.TFrame", padding=12)
        notebook.add(tab_dm, text="Mode B: Private P2P (Noise XX)")

        dm_bar = ttk.Frame(tab_dm, style="Panel.TFrame")
        dm_bar.pack(fill="x", pady=(0, 8))
        ttk.Label(dm_bar, text="Route:", style="Panel.TLabel").pack(side="left")
        self.dm_route = ttk.Combobox(dm_bar, values=["alice -> charlie", "charlie -> alice"], state="readonly", width=16)
        self.dm_route.set("alice -> charlie")
        self.dm_route.pack(side="left", padx=6)
        self.dm_entry = tk.Entry(dm_bar, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, font=("Segoe UI", 10))
        self.dm_entry.pack(side="left", fill="x", expand=True, padx=6)
        self.dm_entry.bind("<Return>", lambda _e: self._send_dm())
        ttk.Button(dm_bar, text="Send Encrypted", style="Accent.TButton", command=self._send_dm).pack(side="left")

        self.dm_log = scrolledtext.ScrolledText(tab_dm, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9), wrap="word", state="disabled")
        self.dm_log.pack(fill="both", expand=True)

        # Tab 3: Inboxes
        tab_inbox = ttk.Frame(notebook, style="Panel.TFrame", padding=12)
        notebook.add(tab_inbox, text="Node Inboxes")
        ttk.Button(tab_inbox, text="Refresh Inboxes", style="Action.TButton", command=lambda: self._send_cmd("inbox")).pack(anchor="e", pady=(0, 6))
        self.inbox_log = scrolledtext.ScrolledText(tab_inbox, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9), wrap="word", state="disabled")
        self.inbox_log.pack(fill="both", expand=True)

        # Tab 4: Passive Observer
        tab_obs = ttk.Frame(notebook, style="Panel.TFrame", padding=12)
        notebook.add(tab_obs, text="Passive Observer")
        ttk.Button(tab_obs, text="Inspect Air Frames & Metrics", style="Action.TButton", command=lambda: self._send_cmd("observer")).pack(anchor="e", pady=(0, 6))
        self.obs_log = scrolledtext.ScrolledText(tab_obs, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9), wrap="word", state="disabled")
        self.obs_log.pack(fill="both", expand=True)

        # Bottom Raw Mesh Engine Log
        bottom = ttk.Frame(self.root, padding=(12, 0, 12, 12))
        bottom.pack(fill="x")
        ttk.Label(bottom, text="Live Swift 6 Engine Output:", font=("Segoe UI", 9, "bold"), foreground=FG_MUTED).pack(anchor="w")
        self.console_log = scrolledtext.ScrolledText(bottom, height=9, bg=BG_INPUT, fg="#cbd5e1", font=("Consolas", 8), wrap="word", state="disabled")
        self.console_log.pack(fill="x", pady=(4, 0))

    def _start_backend(self) -> None:
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        wsl_cmd = (
            "cd /mnt/c" + repo_root[2:].replace("\\", "/") +
            " && export PATH=\"$HOME/.local/share/swift-toolchains/6.4.4/usr/bin:$PATH\" && "
            "stdbuf -oL -eL swift run --scratch-path \"$HOME/.cache/dconn-wsl-build\" DConnApp --interactive"
        )
        try:
            self.proc = subprocess.Popen(
                ["wsl.exe", "-d", "Ubuntu", "bash", "-lc", wsl_cmd],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            threading.Thread(target=self._reader_thread, daemon=True).start()
            self.root.after(1500, lambda: self._send_cmd("status"))
        except Exception as exc:
            self.engine_status_var.set(f"Failed to start WSL Swift engine: {exc}")

    def _reader_thread(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        for line in self.proc.stdout:
            self.output_queue.put(line.rstrip("\r\n"))
        self.output_queue.put("[ENGINE EXITED]")

    def _send_cmd(self, cmd: str) -> None:
        if self.proc and self.proc.stdin and self.proc.poll() is None:
            self.proc.stdin.write(cmd + "\n")
            self.proc.stdin.flush()

    def _toggle_link(self) -> None:
        self.link_up = not self.link_up
        self._send_cmd("link up" if self.link_up else "link down")
        self.link_btn_var.set("Link: UP (Toggle)" if self.link_up else "Link: DOWN (Toggle)")

    def _send_public(self) -> None:
        msg = self.pub_entry.get().strip()
        if not msg:
            return
        sender = self.pub_sender.get()
        self.pub_entry.delete(0, "end")
        self._send_cmd(f"pub {sender} {msg}")

    def _send_dm(self) -> None:
        msg = self.dm_entry.get().strip()
        if not msg:
            return
        route = self.dm_route.get()
        from_node, to_node = ("alice", "charlie") if route.startswith("alice") else ("charlie", "alice")
        self.dm_entry.delete(0, "end")
        self._send_cmd(f"dm {from_node} {to_node} {msg}")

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

    def _poll_output(self) -> None:
        while not self.output_queue.empty():
            raw = self.output_queue.get_nowait()
            line = re.sub(r"^(dconn>\s*)+", "", raw).strip()
            if not line:
                continue

            if "=== DConn Interactive Offline Mesh Console ===" in line:
                self.engine_status_var.set("Swift 6 Engine Ready (WSL 2)")

            self._append_text(self.console_log, line)

            # Update left node cards
            for name in ("Alice", "Bob(Relay)", "Charlie"):
                if line.startswith(f"{name}:"):
                    self.node_vars[name].set(line.split(":", 1)[1].strip())

            # Route Mode A / Mode B lines
            if "PublicMsg[" in line or "published Mode A broadcast" in line:
                self._append_text(self.pub_log, line)
            if "PrivateMsg decrypted" in line or "encrypted Mode B DM" in line or "BLIND RELAY" in line or "Noise XX" in line or "IdentityTransitionProof" in line or "Noise receipt" in line or "out-of-band" in line.lower():
                self._append_text(self.dm_log, line)

            # Capture multi-line inbox / observer snapshots
            if line.startswith("-- Passive Air Observer Log"):
                self.capture_mode = "observer"
                self.capture_buffer = [line]
            elif self.capture_mode == "observer":
                self.capture_buffer.append(line)
                if line.startswith("Metrics:"):
                    self._replace_text(self.obs_log, "\n".join(self.capture_buffer) + "\n")
                    self.capture_mode = None

            if line == "-- Alice --":
                self.capture_mode = "inbox"
                self.capture_buffer = [line]
            elif self.capture_mode == "inbox":
                self.capture_buffer.append(line)
                if line.strip().startswith("Private (") and "-- Charlie --" in "\n".join(self.capture_buffer):
                    self._replace_text(self.inbox_log, "\n".join(self.capture_buffer) + "\n")
                    self.capture_mode = None

        self.root.after(100, self._poll_output)

    def _on_close(self) -> None:
        try:
            self._send_cmd("quit")
            if self.proc and self.proc.poll() is None:
                self.proc.terminate()
        finally:
            self.root.destroy()


def main() -> int:
    parser = argparse.ArgumentParser(description="DConn Windows 11 Desktop GUI")
    parser.add_argument("--self-test", action="store_true", help="Verify Tk UI construction and exit")
    args = parser.parse_args()

    root = tk.Tk()
    if args.self_test:
        root.withdraw()
    _app = DConnDesktopApp(root, headless_test=args.self_test)
    if args.self_test:
        root.update_idletasks()
        root.destroy()
        print("DCONN_WINDOWS_GUI_SELF_TEST_PASS")
        return 0
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

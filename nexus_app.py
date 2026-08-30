# -*- coding: utf-8 -*-
"""
NEXUS Desk - แอปพลิเคชันหน้าจอกราฟิกที่พูดโปรโตคอล NEXUS/1.0
=============================================================
แอปนี้ไม่ได้เพิ่มความสามารถอะไรให้โปรโตคอลเลย มันคือ "ผู้ใช้" อีกรายหนึ่ง
ของ class NexusClient ตัวเดิม เพื่อพิสูจน์ประเด็นสำคัญของการออกแบบโปรโตคอล
ที่ว่า

    โปรโตคอลที่ออกแบบดี ต้องถูกนำไปสร้างโปรแกรมหน้าตาแบบใดก็ได้
    โดยไม่ต้องแก้ตัวโปรโตคอลแม้แต่บรรทัดเดียว

nexus_client.py (CLI) กับ nexus_app.py (GUI) ใช้ไลบรารีตัวเดียวกันทั้งหมด
คุยข้ามกันได้ นั่งห้องเดียวกันได้ และ server มองไม่ออกว่าใครเป็นใคร

สิ่งที่แอปนี้ทำให้ "มองเห็น" ได้ ซึ่ง CLI ทำได้ไม่ดีเท่า
  * Protocol Inspector ด้านล่าง - เห็นทุก frame ที่วิ่งเข้า/ออก พร้อม
    REQ_ID, flags, status code แบบเรียลไทม์ ขณะที่ผู้ใช้กำลังใช้งานอยู่
  * ปุ่ม "ยิง 8 คำขอพร้อมกัน" - เห็น multiplexing ด้วยตาว่า REQUEST ถูก
    ส่งออกไปทั้งชุดก่อน แล้ว RESPONSE จึงทยอยกลับมาโดยจับคู่ด้วย REQ_ID
  * ข้อความจากคนอื่นเด้งขึ้นมาเองโดยผู้ใช้ไม่ได้กดอะไรเลย = server push
  * แถบความคืบหน้าตอนอัปโหลด = การแบ่ง chunk ด้วย flag MORE/END

โครงสร้างเธรด (สำคัญ เพราะ Tkinter ไม่ปลอดภัยกับหลายเธรด)
  main thread   - วาดหน้าจอเท่านั้น
  worker thread - งานที่คุยกับ socket ทุกอย่าง (ห้ามแตะ widget)
  reader thread - อยู่ใน NexusClient อยู่แล้ว คอยรับ frame ตลอดเวลา
  ทั้งสามคุยกันผ่าน queue.Queue ตัวเดียว แล้ว main thread มาดูด้วย after()

วิธีรัน:
    python nexus_app.py
    python nexus_app.py --host 127.0.0.1 --port 52001
    python nexus_app.py --user alice --password alice123     # เติมช่องให้ล่วงหน้า
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import sys
import threading
import time
import traceback


# ---------------------------------------------------------------------------
# ถ้าถูกเปิดด้วย pythonw.exe จะไม่มี stdout ให้ print ลง โมดูลที่เรียก print()
# จะพังทันที จึงต้องรองท่อเปล่าไว้ก่อน import อย่างอื่น
# ---------------------------------------------------------------------------
class _NullIO:
    def write(self, *_a, **_k): return 0
    def flush(self): pass
    def reconfigure(self, **_k): pass
    def isatty(self): return False


if sys.stdout is None:
    sys.stdout = _NullIO()
if sys.stderr is None:
    sys.stderr = _NullIO()

import tkinter as tk                                            # noqa: E402
from tkinter import ttk, filedialog, messagebox                 # noqa: E402

import nexus_protocol as P                                      # noqa: E402
import nexus_client as NC                                       # noqa: E402


# ============================================================ ชุดสีของหน้าจอ

BG      = "#0f1420"     # พื้นหลังหลัก
PANEL   = "#161d2b"     # พื้นของแผง
PANEL2  = "#1d2637"     # พื้นของช่องกรอก / หัวตาราง
LINE    = "#2c374b"
FG      = "#e6ecf5"
MUTED   = "#8fa0bb"
ACCENT  = "#4da3ff"
GREEN   = "#3ddc97"
YELLOW  = "#ffcc66"
RED     = "#ff6b6b"
MAGENTA = "#c792ea"
CYAN    = "#5ad1e6"
ORANGE  = "#ffa657"

# สีตามคลาสของ status code - หลักร้อยบอกความหมายได้ทันที (ดูรายงานข้อ 4.5)
CLASS_COLOR = {1: CYAN, 2: GREEN, 3: YELLOW, 4: RED, 5: MAGENTA}


def pick_font(candidates, size, weight="normal"):
    """เลือกฟอนต์ตัวแรกที่เครื่องนี้มีจริง ไม่งั้น Tk จะไปหยิบฟอนต์มั่ว ๆ มาแทน"""
    try:
        from tkinter import font as tkfont
        have = {f.lower() for f in tkfont.families()}
        for name in candidates:
            if name.lower() in have:
                return (name, size, weight)
    except Exception:
        pass
    return ("TkDefaultFont", size, weight)


# ================================================== ชั้นที่ 1: client ของ GUI

class GuiClient(NC.NexusClient):
    """
    NexusClient ตัวเดิมทุกประการ เปลี่ยนแค่ปลายทางของการรายงาน frame
    จาก "พิมพ์ลง console" เป็น "ส่งเข้าคิวให้หน้าจอวาด"

    จุดที่ดักคือ show_out() / show_in() ซึ่งเป็นคอขวดที่ทุก frame ต้องผ่าน
    อยู่แล้ว จึงไม่ต้องแก้ตรรกะของโปรโตคอลเลยแม้แต่บรรทัดเดียว
    """

    def __init__(self, host, port, sink=None):
        super().__init__(host, port, trace=False, quiet=True)
        self.sink = sink

    def _record(self, frame: P.Frame, direction: str) -> None:
        if self.sink:
            try:
                self.sink(direction, frame)
            except Exception:
                pass

    def show_out(self, frame: P.Frame) -> None:
        self._record(frame, "OUT")

    def show_in(self, frame: P.Frame) -> None:
        self._record(frame, "IN")

    def _wait_quiet(self, req_id: int, timeout: float = 60.0) -> P.Frame:
        # ตัวดาวน์โหลดใช้ทางนี้เพื่อไม่ให้ console รก แต่ในแอปเราอยากเห็น
        # data frame ทุกชิ้นพร้อม flag MORE / END จึงบันทึกเพิ่ม
        frame = super()._wait_quiet(req_id, timeout)
        self._record(frame, "IN")
        return frame


# ======================================================== ชั้นที่ 2: หน้าจอ

class NexusApp(tk.Tk):

    POLL_MS = 40            # main thread มาดูคิวทุก 40 มิลลิวินาที

    def __init__(self, args):
        super().__init__()
        self.args = args

        self.client: GuiClient | None = None
        self.ui_q: queue.Queue = queue.Queue()

        self.current_room: str | None = None
        self.joined: set[str] = set()
        self.transcript: dict[str, list] = {}
        self.files_cache: list[dict] = []
        self.inspector_rows: list[dict] = []
        self.busy = 0

        self.f_ui = pick_font(["Sarabun", "Leelawadee UI", "Tahoma"], 10)
        self.f_ui_b = pick_font(["Sarabun", "Leelawadee UI", "Tahoma"], 10, "bold")
        self.f_big = pick_font(["Sarabun", "Leelawadee UI", "Tahoma"], 15, "bold")
        self.f_mono = pick_font(["JetBrains Mono", "Cascadia Mono", "Consolas"], 9)
        self.f_chat = pick_font(["Sarabun", "Leelawadee UI", "Tahoma"], 11)

        self.title("NEXUS Desk — แอปพลิเคชันบนโปรโตคอล NEXUS/1.0")
        self.geometry("1320x860")
        self.minsize(1100, 700)
        self.configure(bg=BG)

        self._build_style()
        self._build_topbar()
        self._build_body()
        self._build_inspector()
        self._build_statusbar()

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(self.POLL_MS, self._pump)
        self._set_connected(False)

        if args.user:
            self.var_user.set(args.user)
        if args.password:
            self.var_pass.set(args.password)

    # ------------------------------------------------------------- สไตล์

    def _build_style(self):
        st = ttk.Style(self)
        st.theme_use("clam")

        st.configure(".", background=PANEL, foreground=FG, font=self.f_ui,
                     bordercolor=LINE, lightcolor=PANEL, darkcolor=PANEL)
        st.configure("TFrame", background=PANEL)
        st.configure("Dark.TFrame", background=BG)
        st.configure("TLabel", background=PANEL, foreground=FG)
        st.configure("Muted.TLabel", background=PANEL, foreground=MUTED)
        st.configure("Head.TLabel", background=PANEL, foreground=ACCENT,
                     font=self.f_ui_b)
        st.configure("Title.TLabel", background=BG, foreground=FG, font=self.f_big)

        st.configure("TButton", background=PANEL2, foreground=FG,
                     borderwidth=0, focusthickness=0, padding=(10, 5))
        st.map("TButton",
               background=[("active", "#2a3852"),
                           ("disabled", "#1a2232")],
               foreground=[("disabled", "#55627a")])

        st.configure("Accent.TButton", background=ACCENT, foreground="#06121f",
                     font=self.f_ui_b, padding=(12, 6))
        st.map("Accent.TButton",
               background=[("active", "#6fb6ff"), ("disabled", "#26405c")],
               foreground=[("disabled", "#5b7690")])

        st.configure("TEntry", fieldbackground=PANEL2, foreground=FG,
                     insertcolor=FG, borderwidth=0, padding=5)
        st.configure("TCheckbutton", background=PANEL, foreground=MUTED)
        st.map("TCheckbutton", background=[("active", PANEL)])

        st.configure("Treeview", background=PANEL2, fieldbackground=PANEL2,
                     foreground=FG, borderwidth=0, rowheight=22)
        st.configure("Treeview.Heading", background="#243149", foreground=MUTED,
                     borderwidth=0, font=self.f_ui)
        st.map("Treeview.Heading", background=[("active", "#2c3b57")])
        st.map("Treeview", background=[("selected", "#2f4f7a")],
               foreground=[("selected", FG)])

        st.configure("Mono.Treeview", font=self.f_mono, rowheight=20)

        st.configure("TNotebook", background=BG, borderwidth=0)
        st.configure("TNotebook.Tab", background=PANEL, foreground=MUTED,
                     padding=(14, 6), borderwidth=0)
        st.map("TNotebook.Tab", background=[("selected", PANEL2)],
               foreground=[("selected", ACCENT)])

        st.configure("TProgressbar", background=ACCENT, troughcolor=PANEL2,
                     borderwidth=0, thickness=8)
        st.configure("TPanedwindow", background=BG)
        st.configure("Sash", sashthickness=6)

    # ------------------------------------------------------- แถบบนสุด

    def _build_topbar(self):
        bar = tk.Frame(self, bg=BG)
        bar.pack(side="top", fill="x", padx=12, pady=(10, 6))

        tk.Label(bar, text="NEXUS", bg=BG, fg=ACCENT,
                 font=pick_font(["Sarabun", "Leelawadee UI"], 17, "bold")).pack(side="left")
        tk.Label(bar, text="Desk", bg=BG, fg=FG,
                 font=pick_font(["Sarabun", "Leelawadee UI"], 17)).pack(side="left", padx=(4, 2))
        tk.Label(bar, text="/1.0", bg=BG, fg=MUTED, font=self.f_mono).pack(side="left", pady=(6, 0))

        box = tk.Frame(bar, bg=BG)
        box.pack(side="right")

        self.var_host = tk.StringVar(value=self.args.host)
        self.var_port = tk.StringVar(value=str(self.args.port))
        self.var_user = tk.StringVar()
        self.var_pass = tk.StringVar()

        def field(label, var, width, show=None):
            tk.Label(box, text=label, bg=BG, fg=MUTED, font=self.f_ui).pack(side="left", padx=(10, 3))
            e = ttk.Entry(box, textvariable=var, width=width, show=show)
            e.pack(side="left")
            return e

        self.e_host = field("server", self.var_host, 14)
        self.e_port = field(":", self.var_port, 6)
        self.btn_disc = ttk.Button(box, text="ค้นหาใน LAN (UDP)", command=self.do_discover)
        self.btn_disc.pack(side="left", padx=(8, 0))

        self.e_user = field("ผู้ใช้", self.var_user, 12)
        self.e_pass = field("รหัสผ่าน", self.var_pass, 12, show="•")
        self.e_pass.bind("<Return>", lambda _e: self.do_connect())

        self.btn_conn = ttk.Button(box, text="เชื่อมต่อ", style="Accent.TButton",
                                   command=self.do_connect)
        self.btn_conn.pack(side="left", padx=(10, 0))

    # ---------------------------------------------------------- ตัวหน้าจอ

    def _build_body(self):
        self.vpane = ttk.Panedwindow(self, orient="vertical")
        self.vpane.pack(side="top", fill="both", expand=True, padx=12, pady=(0, 0))

        top = ttk.Panedwindow(self.vpane, orient="horizontal")
        self.vpane.add(top, weight=3)

        self._build_left(top)
        self._build_center(top)
        self._build_right(top)

    # ----- คอลัมน์ซ้าย : ห้อง + สมาชิก

    def _build_left(self, parent):
        wrap = ttk.Frame(parent, padding=8)
        parent.add(wrap, weight=1)

        head = ttk.Frame(wrap)
        head.pack(fill="x")
        ttk.Label(head, text="ห้องทั้งหมด", style="Head.TLabel").pack(side="left")
        ttk.Button(head, text="⟳", width=3, command=self.do_rooms).pack(side="right")

        self.tv_rooms = ttk.Treeview(wrap, columns=("m", "f"), show="tree headings")
        self.tv_rooms.heading("#0", text="ห้อง")
        self.tv_rooms.heading("m", text="คน")
        self.tv_rooms.heading("f", text="ไฟล์")
        self.tv_rooms.column("#0", width=140, anchor="w")
        self.tv_rooms.column("m", width=44, anchor="center")
        self.tv_rooms.column("f", width=44, anchor="center")
        self.tv_rooms.pack(fill="both", expand=True, pady=(6, 8))
        self.tv_rooms.bind("<<TreeviewSelect>>", self.on_pick_room)
        self.tv_rooms.tag_configure("in", foreground=GREEN)

        self.tv_who = ttk.Treeview(wrap, columns=("addr",), show="tree headings", height=6)
        self.tv_who.heading("#0", text="ผู้ใช้")
        self.tv_who.heading("addr", text="ที่อยู่")
        self.tv_who.column("#0", width=92)
        self.tv_who.column("addr", width=124)
        self.tv_who.pack(side="bottom", fill="x", pady=(6, 0))

        head2 = ttk.Frame(wrap)
        head2.pack(side="bottom", fill="x")
        ttk.Label(head2, text="คนในห้องนี้", style="Head.TLabel").pack(side="left")
        ttk.Button(head2, text="⟳", width=3, command=self.do_who).pack(side="right")

        ttk.Separator(wrap, orient="horizontal").pack(side="bottom", fill="x", pady=10)

        row = ttk.Frame(wrap)
        row.pack(side="bottom", fill="x")
        self.btn_join = ttk.Button(row, text="เข้าห้อง (JOIN)", command=self.do_join)
        self.btn_join.pack(side="left", expand=True, fill="x", padx=(0, 3))
        self.btn_leave = ttk.Button(row, text="ออก (LEAVE)", command=self.do_leave)
        self.btn_leave.pack(side="left", expand=True, fill="x", padx=(3, 0))

    # ----- คอลัมน์กลาง : บทสนทนา

    def _build_center(self, parent):
        wrap = ttk.Frame(parent, padding=8)
        parent.add(wrap, weight=3)

        head = ttk.Frame(wrap)
        head.pack(fill="x")
        self.lb_room = ttk.Label(head, text="ยังไม่ได้เลือกห้อง", style="Head.TLabel")
        self.lb_room.pack(side="left")
        self.lb_hint = ttk.Label(head, text="", style="Muted.TLabel")
        self.lb_hint.pack(side="right")

        self.txt = tk.Text(wrap, bg=PANEL2, fg=FG, bd=0, wrap="word",
                           font=self.f_chat, padx=10, pady=8,
                           insertbackground=FG, state="disabled",
                           selectbackground="#2f4f7a", height=10)
        self.txt.pack(fill="both", expand=True, pady=(6, 6))

        self.txt.tag_configure("me", foreground=ACCENT, font=self.f_ui_b)
        self.txt.tag_configure("them", foreground=GREEN, font=self.f_ui_b)
        self.txt.tag_configure("body", foreground=FG)
        self.txt.tag_configure("sys", foreground=MUTED, font=self.f_ui)
        self.txt.tag_configure("push", foreground=MAGENTA, font=self.f_mono)
        self.txt.tag_configure("time", foreground="#5c6b85", font=self.f_mono)
        self.txt.tag_configure("err", foreground=RED)

        row = ttk.Frame(wrap)
        row.pack(fill="x")
        self.var_msg = tk.StringVar()
        self.e_msg = ttk.Entry(row, textvariable=self.var_msg, font=self.f_chat)
        self.e_msg.pack(side="left", fill="x", expand=True, ipady=4)
        self.e_msg.bind("<Return>", lambda _e: self.do_say())
        self.btn_say = ttk.Button(row, text="ส่ง (SAY)", style="Accent.TButton",
                                  command=self.do_say)
        self.btn_say.pack(side="left", padx=(6, 0))

    # ----- คอลัมน์ขวา : ไฟล์ + สถิติ

    def _build_right(self, parent):
        nb = ttk.Notebook(parent)
        parent.add(nb, weight=2)

        # --- แท็บไฟล์
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="  ข้อมูลในห้อง  ")

        head = ttk.Frame(tab)
        head.pack(fill="x")
        ttk.Label(head, text="ไฟล์ในห้อง (LIST)", style="Head.TLabel").pack(side="left")
        ttk.Button(head, text="⟳", width=3, command=self.do_list).pack(side="right")

        # ปุ่มและแถบความคืบหน้าถูกวางจากด้านล่างก่อน จึงไม่ถูกตารางเบียดจนหาย
        # เวลาผู้ใช้ย่อหน้าต่างหรือลากเส้นแบ่งขึ้นมา
        foot = ttk.Frame(tab)
        foot.pack(side="bottom", fill="x", pady=(8, 0))

        self.pb = ttk.Progressbar(foot, mode="determinate", maximum=100)
        self.pb.pack(fill="x", pady=(6, 2))
        self.lb_pb = ttk.Label(foot, text="พร้อม", style="Muted.TLabel", font=self.f_mono)
        self.lb_pb.pack(anchor="w")

        row = ttk.Frame(tab)
        row.pack(side="bottom", fill="x")
        self.btn_put = ttk.Button(row, text="อัปโหลด (PUT)", command=self.do_upload)
        self.btn_put.pack(side="left", expand=True, fill="x", padx=(0, 3))
        self.btn_get = ttk.Button(row, text="ดาวน์โหลด (GET)", command=self.do_download)
        self.btn_get.pack(side="left", expand=True, fill="x", padx=3)
        self.btn_del = ttk.Button(row, text="ลบ (DEL)", command=self.do_delete)
        self.btn_del.pack(side="left", expand=True, fill="x", padx=(3, 0))

        self.var_range = tk.BooleanVar(value=False)
        self.var_inm = tk.BooleanVar(value=False)
        opts = ttk.Frame(tab)
        opts.pack(side="bottom", fill="x", pady=(6, 6))
        ttk.Checkbutton(opts, variable=self.var_range,
                        text="ปลายทางมีไฟล์ค้างอยู่ ให้โหลดต่อด้วย Range  → 206"
                        ).pack(anchor="w")
        ttk.Checkbutton(opts, variable=self.var_inm,
                        text="ถามด้วย If-None-Match ก่อน (มีแล้วไม่ต้องโหลด) → 304"
                        ).pack(anchor="w")

        self.tv_files = ttk.Treeview(tab, columns=("size", "owner"), show="tree headings")
        self.tv_files.heading("#0", text="ชื่อ")
        self.tv_files.heading("size", text="ไบต์")
        self.tv_files.heading("owner", text="เจ้าของ")
        self.tv_files.column("#0", width=170)
        self.tv_files.column("size", width=78, anchor="e")
        self.tv_files.column("owner", width=70)
        self.tv_files.pack(fill="both", expand=True, pady=(6, 0))

        # --- แท็บสถิติ
        tab2 = ttk.Frame(nb, padding=8)
        nb.add(tab2, text="  สถิติ server  ")
        head2 = ttk.Frame(tab2)
        head2.pack(fill="x")
        ttk.Label(head2, text="STAT", style="Head.TLabel").pack(side="left")
        ttk.Button(head2, text="ขอสถิติใหม่", command=self.do_stat).pack(side="right")
        self.txt_stat = tk.Text(tab2, bg=PANEL2, fg=FG, bd=0, font=self.f_mono,
                                padx=8, pady=6, state="disabled", wrap="none")
        self.txt_stat.pack(fill="both", expand=True, pady=(6, 0))

    # ------------------------------------------------- แผงตรวจ frame ด้านล่าง

    def _build_inspector(self):
        wrap = ttk.Frame(self.vpane, padding=8)
        self.vpane.add(wrap, weight=2)

        head = ttk.Frame(wrap)
        head.pack(fill="x")
        ttk.Label(head, text="Protocol Inspector", style="Head.TLabel").pack(side="left")
        ttk.Label(head, text="  ทุก frame ที่วิ่งจริงบนสาย — คลิกดูเนื้อ header ได้",
                  style="Muted.TLabel").pack(side="left")

        self.var_follow = tk.BooleanVar(value=True)
        ttk.Button(head, text="ล้าง", command=self.clear_inspector).pack(side="right")
        ttk.Checkbutton(head, text="เลื่อนตาม", variable=self.var_follow).pack(side="right", padx=6)
        self.btn_mux = ttk.Button(head, text="⚡ ยิง 8 คำขอพร้อมกัน (multiplexing)",
                                  command=self.do_mux_demo)
        self.btn_mux.pack(side="right", padx=6)

        body = ttk.Panedwindow(wrap, orient="horizontal")
        body.pack(fill="both", expand=True, pady=(6, 0))

        left = ttk.Frame(body)
        body.add(left, weight=3)

        cols = ("t", "dir", "type", "id", "line", "flags", "len")
        self.tv_ins = ttk.Treeview(left, columns=cols, show="headings",
                                   style="Mono.Treeview")
        for c, txt, w, anc in (("t", "เวลา", 78, "w"), ("dir", "ทิศ", 42, "center"),
                               ("type", "ชนิด", 78, "w"), ("id", "REQ_ID", 58, "e"),
                               ("line", "start-line", 250, "w"),
                               ("flags", "flags", 112, "w"), ("len", "payload", 62, "e")):
            self.tv_ins.heading(c, text=txt)
            self.tv_ins.column(c, width=w, anchor=anc, stretch=(c == "line"))
        self.tv_ins.pack(side="left", fill="both", expand=True)

        sb = ttk.Scrollbar(left, orient="vertical", command=self.tv_ins.yview)
        sb.pack(side="right", fill="y")
        self.tv_ins.configure(yscrollcommand=sb.set)
        self.tv_ins.bind("<<TreeviewSelect>>", self.on_pick_frame)

        for k, col in (("c1", CYAN), ("c2", GREEN), ("c3", YELLOW),
                       ("c4", RED), ("c5", MAGENTA), ("req", ACCENT),
                       ("evt", ORANGE), ("dim", MUTED)):
            self.tv_ins.tag_configure(k, foreground=col)

        right = ttk.Frame(body)
        body.add(right, weight=2)
        self.txt_raw = tk.Text(right, bg=PANEL2, fg=MUTED, bd=0, font=self.f_mono,
                               padx=8, pady=6, state="disabled", wrap="none")
        self.txt_raw.pack(fill="both", expand=True)
        self.txt_raw.tag_configure("k", foreground=ACCENT)
        self.txt_raw.tag_configure("h", foreground=FG)

    def _build_statusbar(self):
        bar = tk.Frame(self, bg=BG, height=30)
        bar.pack(side="bottom", fill="x", padx=12, pady=(4, 8))

        self.lb_pill = tk.Label(bar, text=" ไม่ได้เชื่อมต่อ ", bg="#33202a", fg=RED,
                                font=self.f_ui_b, padx=8, pady=2)
        self.lb_pill.pack(side="left")

        self.lb_status = tk.Label(bar, text="กรอกชื่อผู้ใช้แล้วกดเชื่อมต่อ",
                                  bg=BG, fg=MUTED, font=self.f_ui)
        self.lb_status.pack(side="left", padx=10)

        self.lb_counters = tk.Label(bar, text="", bg=BG, fg="#5c6b85", font=self.f_mono)
        self.lb_counters.pack(side="right")

    # =================================================== ตัวช่วยฝั่งหน้าจอ

    def say_status(self, text, color=MUTED):
        self.lb_status.configure(text=text, fg=color)

    def set_pill(self, text, color, bg):
        self.lb_pill.configure(text=f" {text} ", fg=color, bg=bg)

    def _set_connected(self, ok: bool):
        state = "normal" if ok else "disabled"
        for w in (self.btn_join, self.btn_leave, self.btn_say, self.btn_put,
                  self.btn_get, self.btn_del, self.btn_mux, self.e_msg):
            try:
                w.configure(state=state)
            except tk.TclError:
                pass
        self.btn_conn.configure(text="ตัดการเชื่อมต่อ" if ok else "เชื่อมต่อ")
        for w in (self.e_host, self.e_port, self.e_user, self.e_pass, self.btn_disc):
            w.configure(state="disabled" if ok else "normal")

    def append(self, room, tag, who, text, stamp=None):
        """เก็บบรรทัดลง transcript ของห้อง แล้ววาดถ้ากำลังเปิดห้องนั้นอยู่"""
        rec = (tag, who, text, stamp or time.strftime("%H:%M:%S"))
        self.transcript.setdefault(room, []).append(rec)
        if room == self.current_room:
            self._draw_line(rec)

    def _draw_line(self, rec):
        tag, who, text, stamp = rec
        self.txt.configure(state="normal")
        self.txt.insert("end", f"{stamp}  ", "time")
        if who:
            self.txt.insert("end", f"{who}  ", tag)
            self.txt.insert("end", f"{text}\n", "body")
        else:
            self.txt.insert("end", f"{text}\n", tag)
        self.txt.configure(state="disabled")
        self.txt.see("end")

    def _redraw_transcript(self):
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.configure(state="disabled")
        for rec in self.transcript.get(self.current_room, []):
            self._draw_line(rec)

    # ------------------------------------------------- งานเบื้องหลัง + คิว

    def run_bg(self, fn, *a, **kw):
        """สั่งงานที่ต้องคุยกับ socket ในเธรดแยก ห้ามแตะ widget ในนั้นเด็ดขาด"""
        def runner():
            self.ui_q.put(("busy", +1))
            try:
                fn(*a, **kw)
            except (P.NexusError, ConnectionError, TimeoutError, OSError) as exc:
                self.ui_q.put(("status", f"ผิดพลาด: {exc}", RED))
            except Exception:                       # noqa: BLE001 - กันแอปตาย
                self.ui_q.put(("status", "ข้อผิดพลาดภายในแอป (ดู console)", RED))
                traceback.print_exc()
            finally:
                self.ui_q.put(("busy", -1))
        threading.Thread(target=runner, daemon=True).start()

    def sink(self, direction: str, frame: P.Frame) -> None:
        """ถูกเรียกจากเธรดอื่น — แค่โยนเข้าคิว ห้ามวาดอะไรตรงนี้"""
        self.ui_q.put(("frame", direction, frame))

    def _pump(self):
        """main thread เท่านั้นที่ทำงานตรงนี้ — วาดทุกอย่างที่รออยู่ในคิว"""
        try:
            while True:
                msg = self.ui_q.get_nowait()
                self._handle(msg)
        except queue.Empty:
            pass

        # ดูด EVENT ที่ server push มา (คิวนี้อยู่ใน NexusClient อยู่แล้ว)
        if self.client:
            try:
                while True:
                    self._on_event(self.client.events.get_nowait())
            except queue.Empty:
                pass
            c = self.client.counters
            self.lb_counters.configure(
                text=f"ส่ง {c['sent']}  รับ {c['recv']}  event {c['events']}")

        self.after(self.POLL_MS, self._pump)

    def _handle(self, msg):
        kind = msg[0]

        if kind == "frame":
            self._add_frame(msg[1], msg[2])

        elif kind == "status":
            self.say_status(msg[1], msg[2] if len(msg) > 2 else MUTED)

        elif kind == "busy":
            self.busy = max(0, self.busy + msg[1])
            self.configure(cursor="watch" if self.busy else "")

        elif kind == "code":
            code = msg[1]
            col = CLASS_COLOR.get(code // 100, MUTED)
            self.set_pill(f"{code} {P.phrase(code)}", col, "#1a2433")

        elif kind == "connected":
            self._set_connected(True)
            self.set_pill(f"ออนไลน์ · {msg[1]}", GREEN, "#16301f")
            self.say_status(f"เชื่อมต่อและยืนยันตัวตนแล้วในนาม {msg[1]}", GREEN)
            self.do_rooms()

        elif kind == "disconnected":
            self._set_connected(False)
            self.set_pill("ไม่ได้เชื่อมต่อ", RED, "#33202a")
            self.joined.clear()
            self.tv_who.delete(*self.tv_who.get_children())

        elif kind == "rooms":
            self._fill_rooms(msg[1])

        elif kind == "who":
            self._fill_who(msg[1])

        elif kind == "files":
            self._fill_files(msg[1])

        elif kind == "progress":
            cur, total, label = msg[1], msg[2], msg[3]
            self.pb["value"] = 0 if not total else cur * 100 / total
            self.lb_pb.configure(text=label)

        elif kind == "chat":
            _k, room, tag, who, text = msg
            self.append(room, tag, who, text)

        elif kind == "stat":
            self.txt_stat.configure(state="normal")
            self.txt_stat.delete("1.0", "end")
            self.txt_stat.insert("1.0", msg[1])
            self.txt_stat.configure(state="disabled")

        elif kind == "info":
            messagebox.showinfo(msg[1], msg[2], parent=self)

        elif kind == "error":
            messagebox.showerror(msg[1], msg[2], parent=self)

        elif kind == "joined":
            self.joined.add(msg[1])
            self._mark_rooms()

        elif kind == "left":
            self.joined.discard(msg[1])
            self._mark_rooms()

    # ---------------------------------------------------- แผงตรวจ frame

    def _add_frame(self, direction, frame: P.Frame):
        tname = P.TYPE_NAMES.get(frame.ftype, "?")
        if frame.ftype == P.T_RESPONSE:
            line = f"{frame.code} {frame.phrase}"
            tag = f"c{frame.code // 100}"
        elif frame.ftype == P.T_EVENT:
            line = f"EVENT {frame.event_name}"
            tag = "evt"
        elif frame.ftype in (P.T_PING, P.T_PONG):
            line = tname
            tag = "dim"
        else:
            line = f"{frame.method} {frame.target}"
            tag = "req"

        rec = {"pretty": frame.pretty(),
               "payload": frame.payload,
               "ctype": frame.get("Content-Type", "") or ""}
        self.inspector_rows.append(rec)
        iid = str(len(self.inspector_rows) - 1)

        self.tv_ins.insert("", "end", iid=iid, tags=(tag,), values=(
            time.strftime("%H:%M:%S"),
            "→" if direction == "OUT" else "←",
            tname,
            frame.req_id if frame.req_id else "—",
            line,
            frame.flag_str(),
            len(frame.payload),
        ))
        if self.var_follow.get():
            self.tv_ins.see(iid)

        # เก็บ status code ล่าสุดขึ้นป้ายด้านล่าง
        if frame.ftype == P.T_RESPONSE and direction == "IN":
            self.ui_q.put(("code", frame.code))

    def on_pick_frame(self, _e=None):
        sel = self.tv_ins.selection()
        if not sel:
            return
        rec = self.inspector_rows[int(sel[0])]
        text = rec["pretty"]
        body = rec["payload"]
        if body and not rec["ctype"].startswith("text"):
            text += "\n\n" + P.hexdump(body[:256])
        self.txt_raw.configure(state="normal")
        self.txt_raw.delete("1.0", "end")
        self.txt_raw.insert("1.0", text)
        self.txt_raw.configure(state="disabled")

    def clear_inspector(self):
        self.tv_ins.delete(*self.tv_ins.get_children())
        self.inspector_rows.clear()
        self.txt_raw.configure(state="normal")
        self.txt_raw.delete("1.0", "end")
        self.txt_raw.configure(state="disabled")

    # ------------------------------------------------------- EVENT ที่ push มา

    def _on_event(self, frame: P.Frame):
        """EVENT ทุกตัวใช้ REQ_ID = 0 จึงแยกออกจากคำตอบของคำขอได้ชัดเจน"""
        self._add_frame("IN", frame)
        name = frame.event_name
        room = frame.get("Room", "") or ""

        if name == "MESSAGE":
            self.append(room, "them", frame.get("From", "?"), frame.text(),
                        frame.get("Time"))
        elif name == "JOINED":
            self.append(room, "sys", "", f"» {frame.get('User')} เข้าห้อง "
                                         f"(ตอนนี้ {frame.get('Members')} คน)")
            if room == self.current_room:
                self.do_who()
        elif name == "LEFT":
            self.append(room, "sys", "", f"« {frame.get('User')} ออกจากห้อง")
            if room == self.current_room:
                self.do_who()
        elif name == "FILE_ADDED":
            self.append(room, "push", "", f"[FILE_ADDED] {frame.get('User')} เพิ่ม "
                                          f"{frame.get('Name')} ({frame.get('Length')} ไบต์)")
            if room == self.current_room:
                self.do_list()
        elif name == "FILE_REMOVED":
            self.append(room, "push", "", f"[FILE_REMOVED] {frame.get('User')} ลบ "
                                          f"{frame.get('Name')}")
            if room == self.current_room:
                self.do_list()
        elif name == "SHUTDOWN":
            self.say_status(f"server กำลังปิด: {frame.get('Reason')}", YELLOW)
            messagebox.showwarning("server แจ้งปิดบริการ",
                                   f"เหตุผล: {frame.get('Reason')}\n"
                                   "นี่คือ EVENT SHUTDOWN ที่ server ส่งมาเองก่อนปิด",
                                   parent=self)
        elif name == "DISCONNECTED":
            self.ui_q.put(("disconnected",))
            self.say_status("การเชื่อมต่อหลุด", RED)

    # =========================================================== การกระทำ

    def do_discover(self):
        def work():
            self.ui_q.put(("status", "กำลัง broadcast UDP หา server ในวง LAN…", CYAN))
            found = NC.discover()
            if not found:
                self.ui_q.put(("status", "ไม่พบ server ที่ตอบกลับ", YELLOW))
                return
            best = found[0]
            self.var_host.set(best.get("host", "127.0.0.1"))
            self.var_port.set(str(best.get("tcp_port", P.DEFAULT_TCP_PORT)))
            names = ", ".join(f"{f.get('name')}@{f.get('host')}:{f.get('tcp_port')}"
                              for f in found)
            self.ui_q.put(("status", f"พบ {len(found)} server → {names}", GREEN))
        self.run_bg(work)

    def do_connect(self):
        if self.client and self.client.alive:
            self.run_bg(self._disconnect)
            return

        user = self.var_user.get().strip()
        password = self.var_pass.get()
        if not user or not password:
            messagebox.showwarning("ยังกรอกไม่ครบ",
                                   "ต้องมีชื่อผู้ใช้และรหัสผ่าน\n"
                                   "ตัวอย่าง: alice / alice123", parent=self)
            return

        host = self.var_host.get().strip() or "127.0.0.1"
        try:
            port = int(self.var_port.get())
        except ValueError:
            messagebox.showerror("พอร์ตไม่ถูกต้อง", "พอร์ตต้องเป็นตัวเลข", parent=self)
            return

        def work():
            cli = GuiClient(host, port, sink=self.sink)
            self.ui_q.put(("status", f"กำลังต่อ TCP ไป {host}:{port}…", CYAN))
            cli.connect()
            self.client = cli

            # ลำดับบังคับของโปรโตคอล: HELLO ก่อนเสมอ แล้วจึง AUTH
            res = cli.hello()
            if res.code != 200:
                self.ui_q.put(("error", "HELLO ไม่ผ่าน",
                               f"{res.code} {res.phrase}\n{res.get('Detail','')}"))
                cli.close()
                return

            res = cli.auth(user, password)
            if res.code != 200:
                self.ui_q.put(("error", "ยืนยันตัวตนไม่ผ่าน",
                               f"{res.code} {res.phrase}\n{res.get('Detail','')}"))
                cli.close()
                self.ui_q.put(("disconnected",))
                return

            self.ui_q.put(("connected", user))

        self.run_bg(work)

    def _disconnect(self):
        cli = self.client
        if not cli:
            return
        try:
            cli.call("BYE", "*", {"Reason": "user closed the app"}, timeout=3)
        except Exception:
            pass
        cli.close()
        self.client = None
        self.ui_q.put(("disconnected",))
        self.ui_q.put(("status", "ตัดการเชื่อมต่อแล้ว", MUTED))

    # ----- ห้อง

    def do_rooms(self):
        if not self._ready():
            return

        def work():
            res = self.client.call("ROOMS")
            data = json.loads(res.text()) if res.payload else []
            self.ui_q.put(("rooms", data))
        self.run_bg(work)

    def _fill_rooms(self, data):
        keep = self.current_room
        self.tv_rooms.delete(*self.tv_rooms.get_children())
        for r in data:
            self.tv_rooms.insert("", "end", iid=r["room"], text=r["room"],
                                 values=(r["members"], r["files"]))
        self._mark_rooms()
        if keep and self.tv_rooms.exists(keep):
            self.tv_rooms.selection_set(keep)

    def _mark_rooms(self):
        for iid in self.tv_rooms.get_children():
            self.tv_rooms.item(iid, tags=("in",) if iid in self.joined else ())

    def on_pick_room(self, _e=None):
        sel = self.tv_rooms.selection()
        if not sel:
            return
        self.current_room = sel[0]
        inside = self.current_room in self.joined
        self.lb_room.configure(text=self.current_room)
        self.lb_hint.configure(
            text="อยู่ในห้องนี้ — รับ EVENT ของห้องนี้อยู่"
            if inside else "ยังไม่ได้เข้าห้อง กด JOIN ก่อนจึงจะพูดได้")
        self._redraw_transcript()
        if inside:
            self.do_who()
            self.do_list()

    def do_join(self):
        room = self.current_room
        if not self._ready() or not room:
            return

        def work():
            res = self.client.call("JOIN", room)
            if res.code == 200:
                self.ui_q.put(("joined", room))
                self.ui_q.put(("chat", room, "sys", "",
                               f"— เข้าห้อง {room} แล้ว "
                               f"(สมาชิก: {res.get('Member-List','')}) —"))
                self.ui_q.put(("status", f"เข้าห้อง {room} · 200 OK", GREEN))
            else:
                self.ui_q.put(("status",
                               f"JOIN ไม่สำเร็จ {res.code} {res.phrase} "
                               f"— {res.get('Detail','')}", RED))
                return
            self.do_rooms()
            self.do_who()
            self.do_list()
        self.run_bg(work)

    def do_leave(self):
        room = self.current_room
        if not self._ready() or not room:
            return

        def work():
            res = self.client.call("LEAVE", room)
            if res.code == 200:
                self.ui_q.put(("left", room))
                self.ui_q.put(("chat", room, "sys", "", f"— ออกจากห้อง {room} —"))
            self.ui_q.put(("status", f"LEAVE {room} · {res.code} {res.phrase}",
                           CLASS_COLOR.get(res.code // 100, MUTED)))
            self.do_rooms()
        self.run_bg(work)

    def do_who(self):
        room = self.current_room
        if not self._ready() or not room:
            return

        def work():
            res = self.client.call("WHO", room)
            data = json.loads(res.text()) if res.payload else []
            self.ui_q.put(("who", data))
        self.run_bg(work)

    def _fill_who(self, data):
        self.tv_who.delete(*self.tv_who.get_children())
        for p in data:
            self.tv_who.insert("", "end", text=p.get("user") or "?",
                               values=(p.get("addr", ""),))

    # ----- ข้อความ

    def do_say(self):
        room = self.current_room
        text = self.var_msg.get().strip()
        if not self._ready() or not room or not text:
            return
        self.var_msg.set("")

        def work():
            res = self.client.call("SAY", room, {"Content-Type": "text/plain; charset=utf-8"},
                                   text.encode("utf-8"))
            if res.code == 202:
                # 202 Accepted = server รับแล้วและกำลังกระจายต่อให้คนอื่น
                self.ui_q.put(("chat", room, "me", self.client.user or "ฉัน", text))
            else:
                self.ui_q.put(("chat", room, "sys", "",
                               f"ส่งไม่สำเร็จ: {res.code} {res.phrase} "
                               f"— {res.get('Detail','')}"))
        self.run_bg(work)

    # ----- ไฟล์

    def do_list(self):
        room = self.current_room
        if not self._ready() or not room:
            return

        def work():
            res = self.client.call("LIST", room)
            data = json.loads(res.text()) if res.payload else []
            self.ui_q.put(("files", data))
        self.run_bg(work)

    def _fill_files(self, data):
        # จำแถวที่ผู้ใช้เลือกไว้ก่อน เพราะ EVENT FILE_ADDED/FILE_REMOVED ที่ push
        # เข้ามาระหว่างนั้นจะสั่งรีเฟรชรายการ แล้วทำให้สิ่งที่เลือกไว้หายไปเฉย ๆ
        keep = self.tv_files.selection()
        self.files_cache = data
        self.tv_files.delete(*self.tv_files.get_children())
        for f in data:
            self.tv_files.insert("", "end", iid=f["name"], text=f["name"],
                                 values=(f"{f.get('size', 0):,}", f.get("owner", "")))
        for iid in keep:
            if self.tv_files.exists(iid):
                self.tv_files.selection_add(iid)

    def _picked_file(self):
        sel = self.tv_files.selection()
        if not sel:
            self.say_status("เลือกไฟล์ในรายการก่อน", YELLOW)
            return None
        return sel[0]

    def do_upload(self):
        room = self.current_room
        if not self._ready() or not room:
            return
        if room not in self.joined:
            self.say_status("ต้อง JOIN ห้องก่อนจึงจะอัปโหลดได้ (ไม่งั้นได้ 403)", YELLOW)
            return
        path = filedialog.askopenfilename(parent=self, title="เลือกไฟล์ที่จะอัปโหลด")
        if not path:
            return

        def work():
            name = os.path.basename(path)

            def progress(sent, total):
                self.ui_q.put(("progress", sent, total,
                               f"PUT {name} — ส่งแล้ว {sent:,}/{total:,} ไบต์"))

            res = self.client.upload(room, path, overwrite=False, progress=progress)
            if res.code == 201:
                self.ui_q.put(("progress", 1, 1,
                               f"201 Created — server ตรวจ SHA-256 ตรงแล้ว"))
                self.ui_q.put(("status", f"อัปโหลด {name} สำเร็จ · 201 Created", GREEN))
            elif res.code == 409:
                self.ui_q.put(("progress", 0, 1, "409 Conflict — ชื่อนี้มีอยู่แล้ว"))
                self.ui_q.put(("status", "409 Conflict: มีไฟล์ชื่อนี้อยู่แล้ว "
                                         "(โปรโตคอลกันเขียนทับโดยไม่ตั้งใจ)", YELLOW))
            else:
                self.ui_q.put(("progress", 0, 1, f"{res.code} {res.phrase}"))
                self.ui_q.put(("status", f"อัปโหลดไม่สำเร็จ {res.code} {res.phrase} "
                                         f"— {res.get('Detail','')}", RED))
            self.do_list()
        self.run_bg(work)

    def do_download(self):
        room = self.current_room
        name = self._picked_file()
        if not self._ready() or not room or not name:
            return
        out = filedialog.asksaveasfilename(parent=self, initialfile=name,
                                           title="บันทึกเป็น")
        if not out:
            return

        use_range = self.var_range.get()
        use_inm = self.var_inm.get()

        def work():
            known = None
            start = 0

            if os.path.exists(out):
                have = open(out, "rb").read()
                if use_inm:
                    known = P.sha256_hex(have)
                if use_range:
                    start = len(have)

            self.ui_q.put(("progress", 0, 1,
                           f"GET {name}" + (f" · Range: bytes={start}-" if start else "")
                           + (" · If-None-Match" if known else "")))

            head, data = self.client.download(room, name, resume_from=start,
                                              known_sha=known)

            if head.code == 304:
                self.ui_q.put(("progress", 1, 1,
                               "304 Not Modified — ไฟล์ตรงกันอยู่แล้ว ไม่ส่งข้อมูลเลย"))
                self.ui_q.put(("status", "304 Not Modified: ประหยัดแบนด์วิดท์ทั้งก้อน",
                               YELLOW))
                return
            if head.code >= 400:
                self.ui_q.put(("progress", 0, 1, f"{head.code} {head.phrase}"))
                self.ui_q.put(("status", f"ดาวน์โหลดไม่สำเร็จ {head.code} {head.phrase}",
                               RED))
                return

            mode = "ab" if (start and head.code == 206) else "wb"
            with open(out, mode) as fh:
                fh.write(data)

            if head.code == 206:
                self.ui_q.put(("progress", 1, 1,
                               f"206 Partial Content — ต่อจากไบต์ที่ {start:,} "
                               f"ได้เพิ่ม {len(data):,} ไบต์"))
                self.ui_q.put(("status", f"206 Partial Content · "
                                         f"{head.get('Content-Range','')}", GREEN))
            else:
                self.ui_q.put(("progress", 1, 1,
                               f"200 OK — รับครบ {len(data):,} ไบต์"))
                self.ui_q.put(("status", f"ดาวน์โหลด {name} สำเร็จ ({len(data):,} ไบต์)",
                               GREEN))
        self.run_bg(work)

    def do_delete(self):
        room = self.current_room
        name = self._picked_file()
        if not self._ready() or not room or not name:
            return
        if not messagebox.askyesno("ยืนยันการลบ",
                                   f"ลบ {name} ออกจาก {room} ?", parent=self):
            return

        def work():
            res = self.client.call("DEL", room, {"Name": name})
            self.ui_q.put(("status", f"DEL {name} · {res.code} {res.phrase} "
                                     f"{res.get('Detail','')}",
                           CLASS_COLOR.get(res.code // 100, MUTED)))
            self.do_list()
        self.run_bg(work)

    # ----- สถิติ

    def do_stat(self):
        if not self._ready():
            return

        def work():
            res = self.client.call("STAT")
            self.ui_q.put(("stat", res.text()))
        self.run_bg(work)

    # ----- โชว์ multiplexing

    def do_mux_demo(self):
        """
        ยิง 8 คำขอออกไปติด ๆ กันโดยไม่รอคำตอบทีละอัน แล้วค่อยเก็บผลตาม REQ_ID
        ในแผงด้านล่างจะเห็นชัดว่า REQUEST 8 บรรทัดออกไปก่อน แล้ว RESPONSE
        จึงทยอยกลับมา — สิ่งที่ HTTP/1.1 ทำไม่ได้บน connection เดียว
        """
        if not self._ready():
            return
        room = self.current_room or "#general"

        def work():
            plan = [("ROOMS", "*"), ("STAT", "*"), ("WHO", room), ("LIST", room),
                    ("ROOMS", "*"), ("STAT", "*"), ("WHO", room), ("LIST", room)]
            t0 = time.perf_counter()
            ids = [self.client.begin(m, t) for m, t in plan]      # ส่งทั้งหมดก่อน
            got = [self.client.wait(i) for i in ids]              # แล้วค่อยเก็บผล
            for i in ids:
                self.client.done(i)
            dt = (time.perf_counter() - t0) * 1000
            ok = sum(1 for g in got if g.code < 400)
            self.ui_q.put(("status",
                           f"ยิง {len(ids)} คำขอพร้อมกันบน connection เดียว "
                           f"— ได้คำตอบครบ {ok}/{len(ids)} ใน {dt:.1f} ms "
                           f"(จับคู่ด้วย REQ_ID {ids[0]}–{ids[-1]})", ACCENT))
        self.run_bg(work)

    # ------------------------------------------------------------- ตัวช่วย

    def _ready(self) -> bool:
        if self.client and self.client.alive:
            return True
        self.say_status("ยังไม่ได้เชื่อมต่อ", YELLOW)
        return False

    def on_close(self):
        if self.client and self.client.alive:
            try:
                self.client.call("BYE", "*", {"Reason": "window closed"}, timeout=2)
            except Exception:
                pass
            self.client.close()
        self.destroy()


# ==================================================================== MAIN

def main() -> int:
    ap = argparse.ArgumentParser(description="NEXUS Desk — GUI client ของโปรโตคอล NEXUS/1.0")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=P.DEFAULT_TCP_PORT)
    ap.add_argument("--user", default="")
    ap.add_argument("--password", default="")
    args = ap.parse_args()

    app = NexusApp(args)
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

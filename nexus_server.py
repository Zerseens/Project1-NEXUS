# -*- coding: utf-8 -*-
"""
NEXUS/1.0 Server
================
Server ของโปรโตคอล NEXUS ประกอบด้วย 3 ส่วนที่ทำงานพร้อมกัน

  1) TCP listener            - รับ connection หลัก ๆ (thread ละ 1 client)
  2) UDP discovery responder - ตอบ datagram "NEXUS-DISCOVER" ให้ client
                               หา server เจอเองใน LAN โดยไม่ต้องรู้ IP
  3) Keepalive sweeper       - ส่ง PING และตัด connection ที่เงียบเกินเวลา

วิธีรัน:
    python nexus_server.py                    # ใช้ค่าเริ่มต้นทุกอย่าง
    python nexus_server.py --port 52001 --trace
    python nexus_server.py --max-clients 2    # ไว้ demo status 503
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import sys
import threading
import time

import nexus_protocol as P
from nexus_console import C, banner, code_color, log, paint, setup

# ------------------------------------------------------------------ CONFIG

PING_INTERVAL = 20.0        # วินาที - ส่ง PING ทุก ๆ เท่านี้
IDLE_TIMEOUT = 90.0         # วินาที - ไม่มี traffic เกินนี้ถือว่าตายแล้ว
CHALLENGE_TTL = 30.0        # วินาที - nonce ของ AUTH หมดอายุ
BUCKET_CAPACITY = 30.0      # token bucket - จำนวน request ที่ยิงรัวได้
BUCKET_REFILL = 15.0        # token bucket - เติมกี่ token ต่อวินาที

DEFAULT_USERS = {           # ใช้สร้าง users.json ครั้งแรก
    "alice": "alice123",
    "bob": "bob123",
    "carol": "carol123",
    "admin": "admin123",
}

ROOM_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-_")


# ------------------------------------------------------------- TOKEN BUCKET

class TokenBucket:
    """จำกัดอัตราคำขอต่อ 1 connection - ถ้าเกินจะตอบ 429 Too Many Requests"""

    def __init__(self, capacity: float, refill: float):
        self.capacity = capacity
        self.refill = refill
        self.tokens = capacity
        self.last = time.monotonic()

    def take(self, n: float = 1.0) -> bool:
        now = time.monotonic()
        self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.refill)
        self.last = now
        if self.tokens >= n:
            self.tokens -= n
            return True
        return False

    def retry_after(self) -> float:
        return round(max(0.0, (1.0 - self.tokens) / self.refill), 2)


# ----------------------------------------------------------------- SESSION

class Session:
    """สถานะของ client 1 คนที่ต่อเข้ามา (1 TCP connection)"""

    _seq = 0
    _seq_lock = threading.Lock()

    def __init__(self, sock: socket.socket, addr):
        with Session._seq_lock:
            Session._seq += 1
            self.sid = Session._seq

        self.sock = sock
        self.addr = addr
        self.send_lock = threading.Lock()   # กันหลาย thread เขียน socket พร้อมกัน
        self.user: str | None = None
        self.stage = "new"                  # new -> greeted -> authed
        self.rooms: set[str] = set()
        self.caps: set[str] = set()         # ความสามารถที่ client บอกว่ารองรับ
        self.nonce: str | None = None
        self.nonce_time = 0.0
        self.bucket = TokenBucket(BUCKET_CAPACITY, BUCKET_REFILL)
        self.uploads: dict[int, dict] = {}  # req_id -> สถานะการอัปโหลดที่ค้างอยู่
        self.last_seen = time.monotonic()
        self.connected_at = time.time()
        self.frames_in = 0
        self.frames_out = 0
        self.closing = False

    @property
    def who(self) -> str:
        name = self.user or "-"
        return f"#{self.sid} {self.addr[0]}:{self.addr[1]} ({name})"

    @property
    def compress_ok(self) -> bool:
        return "zlib" in self.caps

    def send(self, frame: P.Frame) -> None:
        if self.closing:
            return
        P.send_frame(self.sock, frame, self.send_lock, self.compress_ok)
        self.frames_out += 1


# ------------------------------------------------------------------ SERVER

class NexusServer:

    def __init__(self, args):
        self.args = args
        self.host = args.host
        self.port = args.port
        self.udp_port = args.udp_port
        self.root = os.path.abspath(args.data_dir)
        self.trace = args.trace
        self.max_clients = args.max_clients
        self.server_name = args.name

        self.users: dict[str, bytes] = {}
        self.sessions: dict[int, Session] = {}
        self.rooms: dict[str, set[int]] = {}     # ชื่อห้อง -> เซ็ตของ sid
        self.lock = threading.RLock()
        self.started = time.time()
        self.running = True

        self.stats = {"connections": 0, "requests": 0, "responses": 0,
                      "events": 0, "bytes_up": 0, "bytes_down": 0,
                      "errors": 0, "discoveries": 0, "peak_clients": 0}

        os.makedirs(os.path.join(self.root, "rooms"), exist_ok=True)
        self._load_users()
        for name in ("#general", "#project", "#files"):
            self._ensure_room(name)

    # ------------------------------------------------------------ ผู้ใช้

    def _load_users(self) -> None:
        path = self.args.users
        if not os.path.exists(path):
            data = {u: {"password_sha256": P.secret_of(pw).hex(), "role": "user"}
                    for u, pw in DEFAULT_USERS.items()}
            data["admin"]["role"] = "admin"
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            log(f"created default user file: {path}", C.YELLOW)

        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        self.users = {u: bytes.fromhex(v["password_sha256"]) for u, v in raw.items()}
        self.roles = {u: v.get("role", "user") for u, v in raw.items()}

    # -------------------------------------------------------------- ห้อง

    def _room_dir(self, room: str) -> str:
        return os.path.join(self.root, "rooms", room.lstrip("#"))

    def _ensure_room(self, room: str) -> None:
        with self.lock:
            if room not in self.rooms:
                self.rooms[room] = set()
                os.makedirs(os.path.join(self._room_dir(room), "files"), exist_ok=True)

    @staticmethod
    def _valid_room(room: str) -> bool:
        return (isinstance(room, str) and room.startswith("#")
                and 2 <= len(room) <= 32
                and all(ch in ROOM_CHARS for ch in room[1:].lower()))

    @staticmethod
    def _valid_filename(name: str) -> bool:
        return (isinstance(name, str) and 1 <= len(name) <= 64
                and "/" not in name and "\\" not in name
                and name not in (".", "..") and not name.startswith("."))

    def _index_path(self, room: str) -> str:
        return os.path.join(self._room_dir(room), "index.json")

    def _read_index(self, room: str) -> dict:
        try:
            with open(self._index_path(room), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _write_index(self, room: str, index: dict) -> None:
        with open(self._index_path(room), "w", encoding="utf-8") as fh:
            json.dump(index, fh, indent=2, ensure_ascii=False)

    # ------------------------------------------------------------- LOG

    def slog(self, sess: Session | None, direction: str, frame: P.Frame,
             extra: str = "") -> None:
        arrow = paint("<--", C.CYAN) if direction == "in" else paint("-->", C.MAGENTA)
        head = paint(sess.who if sess else "server", C.GREY)

        if frame.ftype == P.T_RESPONSE:
            col = code_color(frame.code)
            body = paint(f"{frame.code} {frame.phrase}", col, C.BOLD)
            body += paint(f"  <{P.status_class(frame.code)}>", C.GREY)
        elif frame.ftype == P.T_REQUEST:
            body = paint(f"{frame.method} {frame.target}", C.BOLD)
        elif frame.ftype == P.T_EVENT:
            body = paint(f"EVENT {frame.event_name}", C.MAGENTA)
        else:
            body = P.TYPE_NAMES.get(frame.ftype, "?")

        meta = paint(f"id={frame.req_id} flags={frame.flag_str()} len={len(frame.payload)}",
                     C.GREY)
        log(f"{head} {arrow} {body}  {meta} {extra}")

        if self.trace:
            for line in frame.pretty().splitlines()[1:]:
                print(paint(line, C.GREY), flush=True)

    # ----------------------------------------------------------- ส่ง frame

    def reply(self, sess: Session, req: P.Frame, code: int,
              headers: dict | None = None, payload: bytes = b"",
              flags: int = 0) -> None:
        frame = P.Frame.response(code, headers, payload, req.req_id, flags)
        sess.send(frame)
        self.stats["responses"] += 1
        self.stats["bytes_down"] += len(payload)
        if code >= 400:
            self.stats["errors"] += 1
        self.slog(sess, "out", frame)

    def push_room(self, room: str, name: str, headers: dict,
                  payload: bytes = b"", exclude: int | None = None) -> None:
        """ส่ง EVENT แบบ push ไปให้สมาชิกทุกคนในห้อง (ยกเว้นคนที่ระบุ)"""
        frame = P.Frame.event(name, {**headers, "Room": room}, payload)
        with self.lock:
            targets = [self.sessions[sid] for sid in self.rooms.get(room, set())
                       if sid != exclude and sid in self.sessions]
        for sess in targets:
            try:
                sess.send(frame)
                self.stats["events"] += 1
            except OSError:
                pass
        if targets:
            self.slog(None, "out", frame, extra=paint(f"-> {len(targets)} member(s)", C.GREY))

    # =====================================================================
    #  ตัวจัดการคำสั่ง (handler) แต่ละ method
    # =====================================================================

    def h_hello(self, sess: Session, req: P.Frame) -> None:
        client_proto = req.get("Proto", P.PROTO_ID)
        if not client_proto.startswith(f"{P.PROTO_NAME}/1"):
            raise P.NexusError(426, f"server speaks {P.PROTO_ID}")

        sess.caps = {c.strip() for c in (req.get("Capabilities", "") or "").split(",") if c.strip()}
        sess.stage = "greeted"
        self.reply(sess, req, 200, {
            "Server": f"{self.server_name} {P.PROTO_ID}",
            "Proto": P.PROTO_ID,
            "Capabilities": "zlib,chunked,range,events,auth-hmac",
            "Session": str(sess.sid),
            "Max-File-Size": str(P.MAX_FILE_SIZE),
            "Chunk-Size": str(P.CHUNK_SIZE),
        })

    def h_auth(self, sess: Session, req: P.Frame) -> None:
        if sess.stage == "new":
            raise P.NexusError(403, "HELLO required before AUTH")

        user = (req.get("User", "") or "").strip()
        proof = req.get("Proof")

        # ---- ขั้นที่ 1: ยังไม่ส่งคำตอบมา -> ออก challenge (nonce) ให้
        if proof is None:
            if user not in self.users:
                # ยังคงออก nonce ให้แม้ไม่มี user จริง เพื่อไม่ให้เดาชื่อผู้ใช้ได้
                log(f"{sess.who} auth attempt for unknown user {user!r}", C.YELLOW)
            sess.nonce = secrets.token_hex(16)
            sess.nonce_time = time.monotonic()
            self.reply(sess, req, 101, {"Nonce": sess.nonce,
                                        "Algorithm": "HMAC-SHA256",
                                        "Expires-In": str(int(CHALLENGE_TTL))})
            return

        # ---- ขั้นที่ 2: ตรวจคำตอบ
        if not sess.nonce:
            raise P.NexusError(400, "no challenge in progress")
        if time.monotonic() - sess.nonce_time > CHALLENGE_TTL:
            sess.nonce = None
            raise P.NexusError(401, "challenge expired")

        secret = self.users.get(user)
        ok = secret is not None and P.verify_proof(secret, sess.nonce, user, proof)
        sess.nonce = None
        if not ok:
            raise P.NexusError(401, "invalid credentials")

        with self.lock:
            duplicate = any(s.user == user for s in self.sessions.values() if s is not sess)
        if duplicate and not self.args.allow_multi_login:
            raise P.NexusError(409, f"user {user} already logged in")

        sess.user = user
        sess.stage = "authed"
        self.reply(sess, req, 200, {
            "User": user,
            "Role": self.roles.get(user, "user"),
            "Token": secrets.token_hex(8),
            "Rooms": ",".join(sorted(self.rooms)),
        })

    def h_rooms(self, sess: Session, req: P.Frame) -> None:
        with self.lock:
            data = [{"room": r, "members": len(m),
                     "files": len(self._read_index(r))} for r, m in sorted(self.rooms.items())]
        self.reply(sess, req, 200, {"Content-Type": "application/json",
                                    "Count": str(len(data))},
                   json.dumps(data, ensure_ascii=False).encode("utf-8"))

    def h_join(self, sess: Session, req: P.Frame) -> None:
        room = req.target
        if not self._valid_room(room):
            raise P.NexusError(400, "invalid room name (must be #name)")
        if room in sess.rooms:
            raise P.NexusError(409, "already joined")

        self._ensure_room(room)
        with self.lock:
            self.rooms[room].add(sess.sid)
            sess.rooms.add(room)
            members = sorted(self.sessions[s].user or "?" for s in self.rooms[room]
                             if s in self.sessions)

        self.reply(sess, req, 200, {"Room": room, "Members": str(len(members)),
                                    "Member-List": ",".join(members)})
        self.push_room(room, "JOINED", {"User": sess.user, "Members": str(len(members))},
                       exclude=sess.sid)

    def h_leave(self, sess: Session, req: P.Frame) -> None:
        room = req.target
        if room not in sess.rooms:
            raise P.NexusError(404, "not a member of this room")
        with self.lock:
            self.rooms.get(room, set()).discard(sess.sid)
            sess.rooms.discard(room)
        self.reply(sess, req, 200, {"Room": room})
        self.push_room(room, "LEFT", {"User": sess.user}, exclude=sess.sid)

    def h_say(self, sess: Session, req: P.Frame) -> None:
        room = req.target
        if room not in sess.rooms:
            raise P.NexusError(403, "join the room before speaking")
        text = req.text().strip()
        if not text:
            raise P.NexusError(400, "empty message")
        if len(req.payload) > 4096:
            raise P.NexusError(413, "message too long (max 4096 bytes)")

        msg_id = secrets.token_hex(4)
        self.reply(sess, req, 202, {"Message-Id": msg_id, "Room": room})
        self.push_room(room, "MESSAGE",
                       {"From": sess.user, "Message-Id": msg_id,
                        "Time": time.strftime("%H:%M:%S"),
                        "Content-Type": "text/plain; charset=utf-8"},
                       req.payload, exclude=sess.sid)

    def h_who(self, sess: Session, req: P.Frame) -> None:
        room = req.target
        with self.lock:
            if room not in self.rooms:
                raise P.NexusError(404, "no such room")
            people = []
            for sid in self.rooms[room]:
                s = self.sessions.get(sid)
                if s:
                    people.append({"user": s.user, "sid": s.sid,
                                   "addr": f"{s.addr[0]}:{s.addr[1]}",
                                   "online_for": round(time.time() - s.connected_at, 1)})
        self.reply(sess, req, 200, {"Content-Type": "application/json",
                                    "Room": room, "Count": str(len(people))},
                   json.dumps(people, ensure_ascii=False).encode("utf-8"))

    def h_list(self, sess: Session, req: P.Frame) -> None:
        room = req.target
        if room not in self.rooms:
            raise P.NexusError(404, "no such room")
        index = self._read_index(room)
        items = [{"name": k, **v} for k, v in sorted(index.items())]
        if not items:
            self.reply(sess, req, 204, {"Room": room, "Count": "0"})
            return
        self.reply(sess, req, 200, {"Content-Type": "application/json",
                                    "Room": room, "Count": str(len(items))},
                   json.dumps(items, ensure_ascii=False).encode("utf-8"))

    # -------------------------------------------------- PUT (อัปโหลดไฟล์)

    def h_put(self, sess: Session, req: P.Frame) -> None:
        """
        ขั้นที่ 1 ของการอัปโหลด: ตรวจสอบก่อนว่ารับได้ไหม
        ถ้าผ่าน ตอบ 100 Continue แล้วรอ data frame ที่ใช้ req_id เดียวกัน
        """
        room = req.target
        name = req.get("Name", "")
        size = req.geti("Length", -1)
        digest = (req.get("SHA256", "") or "").lower()

        if room not in sess.rooms:
            raise P.NexusError(403, "join the room first")
        if not self._valid_filename(name):
            raise P.NexusError(400, "invalid file name")
        if size < 0:
            raise P.NexusError(400, "missing Length header")
        if size > P.MAX_FILE_SIZE:
            raise P.NexusError(413, f"file exceeds {P.MAX_FILE_SIZE} bytes")
        if len(digest) != 64:
            raise P.NexusError(400, "missing or bad SHA256 header")

        index = self._read_index(room)
        if name in index and (req.get("Overwrite", "no") or "no").lower() != "yes":
            raise P.NexusError(409, "file already exists (send Overwrite: yes)")

        free = self.args.quota - self._room_usage(room)
        if size > free:
            raise P.NexusError(507, f"room quota exceeded ({free} bytes free)")

        sess.uploads[req.req_id] = {"room": room, "name": name, "size": size,
                                    "sha256": digest, "buf": bytearray(),
                                    "started": time.monotonic()}
        self.reply(sess, req, 100, {"Chunk-Size": str(P.CHUNK_SIZE), "Name": name})

    def _handle_upload_chunk(self, sess: Session, req: P.Frame) -> None:
        """ขั้นที่ 2: รับ data frame ต่อเนื่องจนกว่าจะเจอ flag END"""
        state = sess.uploads[req.req_id]
        state["buf"] += req.payload

        if len(state["buf"]) > state["size"]:
            del sess.uploads[req.req_id]
            raise P.NexusError(413, "sent more data than declared Length")

        if not (req.flags & P.F_END):
            return                                    # ยังไม่จบ รอ frame ถัดไป

        del sess.uploads[req.req_id]
        data = bytes(state["buf"])

        if len(data) != state["size"]:
            raise P.NexusError(400, f"length mismatch: got {len(data)}, declared {state['size']}")

        actual = P.sha256_hex(data)
        if actual != state["sha256"]:
            raise P.NexusError(422, f"sha256 mismatch (got {actual[:16]}...)")

        room, name = state["room"], state["name"]
        path = os.path.join(self._room_dir(room), "files", name)
        with open(path, "wb") as fh:
            fh.write(data)

        index = self._read_index(room)
        index[name] = {"size": len(data), "sha256": actual, "owner": sess.user,
                       "uploaded": time.strftime("%Y-%m-%d %H:%M:%S")}
        self._write_index(room, index)

        elapsed = max(1e-6, time.monotonic() - state["started"])
        self.stats["bytes_up"] += len(data)
        self.reply(sess, req, 201, {"Name": name, "Room": room,
                                    "Length": str(len(data)), "SHA256": actual,
                                    "Rate-KBps": f"{len(data) / 1024 / elapsed:.1f}"})
        self.push_room(room, "FILE_ADDED",
                       {"User": sess.user, "Name": name, "Length": str(len(data))},
                       exclude=sess.sid)

    # -------------------------------------------------- GET (ดาวน์โหลดไฟล์)

    def h_get(self, sess: Session, req: P.Frame) -> None:
        room = req.target
        name = req.get("Name", "")
        if room not in self.rooms:
            raise P.NexusError(404, "no such room")
        if not self._valid_filename(name):
            raise P.NexusError(400, "invalid file name")

        index = self._read_index(room)
        if name not in index:
            raise P.NexusError(404, f"no file named {name}")

        path = os.path.join(self._room_dir(room), "files", name)
        if not os.path.exists(path):
            raise P.NexusError(500, "index/disk out of sync")

        total = os.path.getsize(path)
        meta = index[name]

        # ถ้า client บอก sha มาแล้วตรงกัน แปลว่ามีไฟล์นี้อยู่แล้ว ไม่ต้องส่งซ้ำ
        if (req.get("If-None-Match", "") or "").lower() == meta["sha256"]:
            self.reply(sess, req, 304, {"Name": name, "SHA256": meta["sha256"]})
            return

        # รองรับ Range: bytes=<offset>-   (ดาวน์โหลดต่อจากที่ค้างไว้)
        start = 0
        rng = req.get("Range", "")
        if rng:
            try:
                start = int(rng.split("=", 1)[1].split("-", 1)[0])
            except (IndexError, ValueError):
                raise P.NexusError(400, "bad Range header") from None
            if not 0 <= start < total:
                raise P.NexusError(400, f"range {start} outside 0..{total - 1}")

        code = 206 if start else 200
        headers = {"Name": name, "Length": str(total - start), "Total": str(total),
                   "SHA256": meta["sha256"], "Owner": meta.get("owner", "?"),
                   "Content-Type": "application/octet-stream",
                   "Chunk-Size": str(P.CHUNK_SIZE)}
        if start:
            headers["Content-Range"] = f"bytes {start}-{total - 1}/{total}"

        # frame แรก: header อย่างเดียว ตั้ง flag MORE บอกว่ายังมีต่อ
        self.reply(sess, req, code, headers, b"", P.F_MORE)

        sent = 0
        with open(path, "rb") as fh:
            fh.seek(start)
            remaining = total - start
            while True:
                chunk = fh.read(P.CHUNK_SIZE)
                remaining -= len(chunk)
                last = remaining <= 0
                frame = P.Frame.response(code, {"Seq": str(sent // P.CHUNK_SIZE)},
                                         chunk, req.req_id,
                                         P.F_END if last else P.F_MORE)
                sess.send(frame)
                sent += len(chunk)
                if last:
                    break

        self.stats["bytes_down"] += sent
        log(f"{sess.who} {paint('-->', C.MAGENTA)} streamed {sent} bytes of {name} "
            f"in {(sent + P.CHUNK_SIZE - 1) // P.CHUNK_SIZE} chunk(s)", C.GREY)

    def h_del(self, sess: Session, req: P.Frame) -> None:
        room, name = req.target, req.get("Name", "")
        if room not in sess.rooms:
            raise P.NexusError(403, "join the room first")
        index = self._read_index(room)
        if name not in index:
            raise P.NexusError(404, "no such file")
        if index[name].get("owner") != sess.user and self.roles.get(sess.user) != "admin":
            raise P.NexusError(403, "only the owner or an admin can delete this file")

        try:
            os.remove(os.path.join(self._room_dir(room), "files", name))
        except OSError:
            pass
        del index[name]
        self._write_index(room, index)
        self.reply(sess, req, 200, {"Name": name, "Room": room})
        self.push_room(room, "FILE_REMOVED", {"User": sess.user, "Name": name},
                       exclude=sess.sid)

    def h_stat(self, sess: Session, req: P.Frame) -> None:
        with self.lock:
            info = {
                "server": self.server_name,
                "proto": P.PROTO_ID,
                "uptime_sec": round(time.time() - self.started, 1),
                "clients_now": len(self.sessions),
                "max_clients": self.max_clients,
                "threads_alive": threading.active_count(),
                "users_online": sorted(s.user for s in self.sessions.values() if s.user),
                "rooms": {r: len(m) for r, m in sorted(self.rooms.items())},
                "counters": dict(self.stats),
            }
        self.reply(sess, req, 200, {"Content-Type": "application/json"},
                   json.dumps(info, ensure_ascii=False, indent=2).encode("utf-8"))

    def h_bye(self, sess: Session, req: P.Frame) -> None:
        self.reply(sess, req, 200, {"Bye": "see you"})
        sess.closing = True

    HANDLERS = {
        "HELLO": h_hello, "AUTH": h_auth, "ROOMS": h_rooms, "JOIN": h_join,
        "LEAVE": h_leave, "SAY": h_say, "WHO": h_who, "LIST": h_list,
        "PUT": h_put, "GET": h_get, "DEL": h_del, "STAT": h_stat, "BYE": h_bye,
    }
    PUBLIC = {"HELLO", "AUTH", "BYE"}       # method ที่ยังไม่ต้อง login ก็เรียกได้

    # -------------------------------------------------------------- ROUTER

    def dispatch(self, sess: Session, req: P.Frame) -> None:
        method = req.method

        # data frame ที่ต่อเนื่องจาก PUT เดิม -> ไม่ต้องผ่าน router ปกติ
        if req.req_id in sess.uploads:
            self._handle_upload_chunk(sess, req)
            return

        if not sess.bucket.take():
            raise P.NexusError(429, f"slow down, retry after {sess.bucket.retry_after()}s")

        # ลำดับขั้นตอนบังคับ: HELLO -> AUTH -> คำสั่งอื่น ๆ
        if sess.stage == "new" and method not in ("HELLO", "BYE"):
            raise P.NexusError(403, "HELLO required before any other method")

        handler = self.HANDLERS.get(method)
        if handler is None:
            raise P.NexusError(405, f"unknown method {method}")
        if method not in self.PUBLIC and sess.stage != "authed":
            raise P.NexusError(401, "authenticate first (HELLO -> AUTH)")

        handler(self, sess, req)

    # -------------------------------------------------- 1 thread ต่อ 1 client

    def handle_client(self, sock: socket.socket, addr) -> None:
        sess = Session(sock, addr)
        sock.settimeout(IDLE_TIMEOUT)

        with self.lock:
            if len(self.sessions) >= self.max_clients:
                over = True
            else:
                over = False
                self.sessions[sess.sid] = sess
                self.stats["connections"] += 1
                # จำนวน client พร้อมกันสูงสุดที่เคยรับได้ - ใช้พิสูจน์ความสามารถ concurrency
                self.stats["peak_clients"] = max(self.stats["peak_clients"],
                                                 len(self.sessions))

        if over:
            # เต็มแล้ว - ตอบ 503 แล้วปิดทันที (ไว้ demo ด้วย --max-clients)
            log(f"{addr[0]}:{addr[1]} rejected - server full", C.RED)
            try:
                P.send_frame(sock, P.Frame.response(503, {"Retry-After": "5"},
                                                    b"server at capacity"))
            except OSError:
                pass
            sock.close()
            return

        log(f"connection opened  {sess.who}", C.GREEN)
        try:
            while self.running and not sess.closing:
                try:
                    frame = P.read_frame(sock)
                except P.NexusError as err:
                    # frame ผิดรูปแบบ - ตอบ error กลับด้วย req_id เดิม
                    # ถ้า fatal แปลว่า resync stream ไม่ได้ ต้องปิด connection
                    self.stats["errors"] += 1
                    log(f"framing error       {sess.who}: {err} "
                        f"({'fatal' if err.fatal else 'recoverable'})", C.RED)
                    bad = P.Frame.response(err.code, {"Detail": err.detail},
                                           b"", err.req_id)
                    sess.send(bad)
                    self.slog(sess, "out", bad)
                    if err.fatal:
                        break
                    continue

                sess.last_seen = time.monotonic()
                sess.frames_in += 1
                self.stats["bytes_up"] += len(frame.payload)

                if frame.ftype == P.T_PING:
                    sess.send(P.Frame(P.T_PONG, "PONG", {}, frame.payload, frame.req_id))
                    continue
                if frame.ftype == P.T_PONG:
                    continue
                if frame.ftype != P.T_REQUEST:
                    self.slog(sess, "in", frame)
                    raise P.NexusError(400, "client may only send REQUEST/PING/PONG")

                self.stats["requests"] += 1
                self.slog(sess, "in", frame)
                try:
                    self.dispatch(sess, frame)
                except P.NexusError as err:
                    self.reply(sess, frame, err.code, {"Detail": err.detail})
                except Exception as err:                     # กันไม่ให้ server ล้ม
                    log(f"handler crashed: {err!r}", C.RED)
                    self.reply(sess, frame, 500, {"Detail": type(err).__name__})

        except P.ConnectionClosed:
            pass
        except socket.timeout:
            log(f"idle timeout        {sess.who}", C.YELLOW)
        except P.NexusError as err:
            log(f"protocol error      {sess.who}: {err}", C.RED)
            try:
                P.send_frame(sock, P.Frame.response(err.code, {"Detail": err.detail}))
            except OSError:
                pass
        except OSError:
            pass
        finally:
            self.cleanup(sess)

    def cleanup(self, sess: Session) -> None:
        with self.lock:
            self.sessions.pop(sess.sid, None)
            rooms = list(sess.rooms)
            for room in rooms:
                self.rooms.get(room, set()).discard(sess.sid)
        for room in rooms:
            self.push_room(room, "LEFT", {"User": sess.user or "?", "Reason": "disconnect"})
        try:
            sess.sock.close()
        except OSError:
            pass
        log(f"connection closed  {sess.who}  "
            f"(in={sess.frames_in} out={sess.frames_out} frames)", C.YELLOW)

    def _room_usage(self, room: str) -> int:
        return sum(m.get("size", 0) for m in self._read_index(room).values())

    # ------------------------------------------------- UDP DISCOVERY (ข้อดี UDP)

    def udp_discovery_loop(self) -> None:
        """
        ทำไมส่วนนี้ถึงใช้ UDP ไม่ใช่ TCP:
          - ต้อง "ตะโกนถาม" ทั้ง subnet พร้อมกัน (broadcast) ซึ่ง TCP ทำไม่ได้
            เพราะ TCP ต้อง handshake กับปลายทางทีละเครื่อง
          - ข้อความสั้นมาก จบใน datagram เดียว ไม่ต้องการลำดับหรือการเชื่อมต่อ
          - หายก็ไม่เป็นไร ถามใหม่ได้ (loss-tolerant)
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("", self.udp_port))
        except OSError as err:
            log(f"UDP discovery disabled: {err}", C.YELLOW)
            return

        log(f"UDP discovery listening on 0.0.0.0:{self.udp_port}", C.CYAN)
        sock.settimeout(1.0)
        while self.running:
            try:
                data, peer = sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data.startswith(b"NEXUS-DISCOVER"):
                continue
            self.stats["discoveries"] += 1
            with self.lock:
                info = {"proto": P.PROTO_ID, "name": self.server_name,
                        "tcp_port": self.port, "clients": len(self.sessions),
                        "max_clients": self.max_clients,
                        "rooms": sorted(self.rooms),
                        "uptime_sec": round(time.time() - self.started, 1)}
            try:
                sock.sendto(b"NEXUS-OFFER " + json.dumps(info).encode("utf-8"), peer)
                log(f"UDP discovery reply -> {peer[0]}:{peer[1]}", C.CYAN)
            except OSError:
                pass
        sock.close()

    # --------------------------------------------------------- KEEPALIVE

    def keepalive_loop(self) -> None:
        while self.running:
            time.sleep(PING_INTERVAL)
            now = time.monotonic()
            with self.lock:
                sessions = list(self.sessions.values())
            for sess in sessions:
                if now - sess.last_seen > IDLE_TIMEOUT:
                    log(f"dropping idle       {sess.who}", C.YELLOW)
                    try:
                        sess.sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    continue
                try:
                    sess.send(P.Frame(P.T_PING, "PING", {}, b"", 0))
                except OSError:
                    pass

    # -------------------------------------------------------------- MAIN

    def serve(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(16)
        srv.settimeout(1.0)

        banner(f"NEXUS SERVER  |  {P.PROTO_ID}",
               f"{self.server_name}  |  TCP {self.host}:{self.port}  |  "
               f"data={self.root}  |  max-clients={self.max_clients}")
        log(f"users loaded: {', '.join(sorted(self.users))}", C.GREY)
        log(f"rooms ready : {', '.join(sorted(self.rooms))}", C.GREY)
        log("waiting for connections... (Ctrl+C to stop)", C.BOLD)

        threading.Thread(target=self.udp_discovery_loop, daemon=True).start()
        threading.Thread(target=self.keepalive_loop, daemon=True).start()

        try:
            while True:
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                threading.Thread(target=self.handle_client, args=(conn, addr),
                                 daemon=True).start()
        except KeyboardInterrupt:
            print()
            log("shutting down - notifying clients...", C.YELLOW)
            self.running = False
            with self.lock:
                sessions = list(self.sessions.values())
            for sess in sessions:
                try:
                    sess.send(P.Frame.event("SHUTDOWN", {"Reason": "server stopping"}))
                    sess.sock.close()
                except OSError:
                    pass
            log(f"final counters: {json.dumps(self.stats)}", C.GREY)
        finally:
            srv.close()


# --------------------------------------------------------------------- CLI

def main() -> int:
    setup()
    ap = argparse.ArgumentParser(description="NEXUS/1.0 server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=P.DEFAULT_TCP_PORT)
    ap.add_argument("--udp-port", type=int, default=P.DEFAULT_UDP_PORT)
    ap.add_argument("--data-dir", default="server_data")
    ap.add_argument("--users", default="users.json")
    ap.add_argument("--name", default="nexus-hub-01")
    ap.add_argument("--max-clients", type=int, default=32)
    ap.add_argument("--quota", type=int, default=32 * 1024 * 1024,
                    help="โควตาพื้นที่ไฟล์ต่อ 1 ห้อง (ไบต์)")
    ap.add_argument("--allow-multi-login", action="store_true",
                    help="ยอมให้ user เดียวกัน login ซ้อนได้")
    ap.add_argument("--trace", action="store_true",
                    help="พิมพ์ header ทุกบรรทัดของทุก frame")
    args = ap.parse_args()

    NexusServer(args).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())

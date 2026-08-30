# -*- coding: utf-8 -*-
"""
NEXUS/1.0 - Networked EXchange and Update Service
=================================================
Application-Layer Protocol ที่ออกแบบเองสำหรับ Project 1: Socket Programming

โมดูลนี้เป็น "ชั้นล่างสุด" ของโปรโตคอล ทำหน้าที่ 3 อย่าง
  1) กำหนดรูปแบบ frame (message framing) บน TCP byte-stream
  2) encode / decode frame  (serialize <-> deserialize)
  3) เก็บตาราง status code / status phrase ทั้งหมดของโปรโตคอล

------------------------------------------------------------------
รูปแบบ FRAME  (ทุก integer เป็น big-endian / network byte order)
------------------------------------------------------------------
 byte    0  1 | 2 | 3 | 4 |  5  6  7  8 |  9 10 | 11 12 13 14 |
        +-----+---+---+---+-------------+-------+-------------+
        |MAGIC|VER|TYP|FLG|   REQ_ID    | HLEN  |    PLEN     |
        +-----+---+---+---+-------------+-------+-------------+
        |  HEADER BLOCK : HLEN bytes  (UTF-8 text)            |
        +-----------------------------------------------------+
        |  PAYLOAD      : PLEN bytes  (binary)                |
        +-----------------------------------------------------+

  MAGIC   2 ไบต์  = b"NX"   ใช้ตรวจว่าเป็น frame ของ NEXUS จริง
  VER     1 ไบต์  = 1       เวอร์ชันโปรโตคอล (ใช้ต่อรองเวอร์ชัน)
  TYP     1 ไบต์  ชนิด frame  (REQUEST / RESPONSE / EVENT / PING / PONG)
  FLG     1 ไบต์  bit flags   (COMPRESSED / MORE / END)
  REQ_ID  4 ไบต์  เลขอ้างอิงคำขอ ใช้จับคู่ request<->response
                  และทำ multiplexing หลายคำขอพร้อมกันบน 1 connection
  HLEN    2 ไบต์  ความยาว header block เป็นไบต์
  PLEN    4 ไบต์  ความยาว payload เป็นไบต์

HEADER BLOCK เป็นข้อความ UTF-8 อ่านออกด้วยตา (ดีเวลา demo) รูปแบบ:
    <start-line>CRLF
    Key: Value CRLF
    Key: Value CRLF
    CRLF                      <-- บรรทัดว่างปิดท้าย

  start-line ของ REQUEST   :  <METHOD> <TARGET> NEXUS/1.0
  start-line ของ RESPONSE  :  NEXUS/1.0 <STATUS-CODE> <STATUS-PHRASE>
  start-line ของ EVENT     :  EVENT <EVENT-NAME> NEXUS/1.0
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import zlib
from dataclasses import dataclass, field

# ---------------------------------------------------------------- ค่าคงที่

PROTO_NAME = "NEXUS"
PROTO_VERSION = 1
PROTO_ID = f"{PROTO_NAME}/{PROTO_VERSION}.0"

MAGIC = b"NX"

DEFAULT_TCP_PORT = 52001        # ช่องทางหลัก - บริการทั้งหมดวิ่งบน TCP
DEFAULT_UDP_PORT = 52002        # ช่องทางรอง  - ใช้ค้นหา server ใน LAN (UDP)

# --- ชนิดของ frame -------------------------------------------------------
T_REQUEST = 0x01                # client -> server   ขอให้ทำอะไรบางอย่าง
T_RESPONSE = 0x02               # server -> client   ผลลัพธ์ของคำขอ
T_EVENT = 0x03                  # server -> client   แจ้งเตือนแบบ push
T_PING = 0x04                   # keepalive ถามว่ายังอยู่ไหม
T_PONG = 0x05                   # keepalive ตอบว่ายังอยู่

TYPE_NAMES = {
    T_REQUEST: "REQUEST",
    T_RESPONSE: "RESPONSE",
    T_EVENT: "EVENT",
    T_PING: "PING",
    T_PONG: "PONG",
}

# --- flag bits -----------------------------------------------------------
F_COMPRESSED = 0x01             # payload ถูกบีบอัดด้วย zlib
F_MORE = 0x02                   # ยังมี frame ต่อของคำขอเดิม (streaming)
F_END = 0x04                    # frame สุดท้ายของ stream

FLAG_NAMES = [(F_COMPRESSED, "COMPRESSED"), (F_MORE, "MORE"), (F_END, "END")]

# --- ขีดจำกัด (ป้องกัน DoS / buffer โต) ----------------------------------
MAX_HEADER = 8 * 1024             # header block ยาวสุด 8 KiB
MAX_PAYLOAD = 1024 * 1024         # payload ต่อ 1 frame ยาวสุด 1 MiB
CHUNK_SIZE = 128 * 1024           # ขนาด chunk ที่ใช้ตอนส่งไฟล์
MAX_FILE_SIZE = 64 * 1024 * 1024  # ไฟล์ใหญ่สุดที่ server ยอมรับ 64 MiB
COMPRESS_THRESHOLD = 512          # payload เล็กกว่านี้ไม่ต้องเสียเวลาบีบอัด

FRAME_HEADER = struct.Struct("!2sBBBIHI")   # = 15 ไบต์พอดี
FRAME_HEADER_SIZE = FRAME_HEADER.size

# ---------------------------------------------------------------- METHODS

METHODS = (
    "HELLO",    # เริ่มต้นเจรจา capability + version
    "AUTH",     # ยืนยันตัวตนแบบ challenge-response
    "ROOMS",    # ขอรายชื่อห้องทั้งหมด
    "JOIN",     # เข้าห้อง (สมัครรับ event ของห้องนั้น)
    "LEAVE",    # ออกจากห้อง
    "SAY",      # ส่งข้อความเข้าห้อง -> server push ต่อให้สมาชิกคนอื่น
    "WHO",      # ดูว่าใครอยู่ในห้อง
    "LIST",     # ดูรายการไฟล์ในห้อง
    "PUT",      # อัปโหลดไฟล์ (chunked + checksum)
    "GET",      # ดาวน์โหลดไฟล์ (รองรับ Range = ดาวน์โหลดต่อจากที่ค้าง)
    "DEL",      # ลบไฟล์
    "STAT",     # ขอสถิติของ server
    "BYE",      # ปิดการเชื่อมต่ออย่างสุภาพ
)

# ---------------------------------------------------------- STATUS  CODES
# แบ่งเป็น 5 คลาสเหมือน HTTP เพื่อให้ client ตัดสินใจได้จากหลักร้อย
STATUS_PHRASES = {
    # 1xx - Informational : รับทราบแล้ว แต่ยังไม่จบ
    100: "Continue",
    101: "Challenge Issued",
    102: "Processing",
    # 2xx - Success
    200: "OK",
    201: "Created",
    202: "Accepted",
    204: "No Content",
    206: "Partial Content",
    # 3xx - Conditional
    304: "Not Modified",
    # 4xx - Client Error
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    413: "Payload Too Large",
    415: "Unsupported Media Type",
    422: "Checksum Mismatch",
    426: "Upgrade Required",
    429: "Too Many Requests",
    # 5xx - Server Error
    500: "Internal Server Error",
    501: "Not Implemented",
    503: "Service Unavailable",
    507: "Insufficient Storage",
}


def phrase(code: int) -> str:
    """คืน status phrase ของ status code (ถ้าไม่รู้จักคืน 'Unknown')"""
    return STATUS_PHRASES.get(code, "Unknown")


def status_class(code: int) -> str:
    """คืนชื่อคลาสของ status code ไว้ใช้ตอนพิมพ์ log"""
    return {1: "Informational", 2: "Success", 3: "Conditional",
            4: "Client Error", 5: "Server Error"}.get(code // 100, "Unknown")


# --------------------------------------------------------------- EXCEPTION

class NexusError(Exception):
    """
    ข้อผิดพลาดระดับโปรโตคอล ที่แปลงเป็น status code ได้ทันที

    fatal = True  หมายถึงอ่าน stream ต่อไม่ได้แล้ว (ไม่รู้ว่า frame ถัดไปเริ่มตรงไหน)
                  ผู้รับต้องตอบ error แล้วปิด connection
    fatal = False หมายถึงอ่าน frame นั้นครบแล้ว แค่เนื้อหาข้างในผิด
                  จึงตอบ error กลับไปแล้วทำงานต่อบน connection เดิมได้
    """

    def __init__(self, code: int, detail: str = "", req_id: int = 0, fatal: bool = True):
        super().__init__(f"{code} {phrase(code)}" + (f" - {detail}" if detail else ""))
        self.code = code
        self.detail = detail
        self.req_id = req_id
        self.fatal = fatal


class ConnectionClosed(Exception):
    """อีกฝั่งปิด TCP connection ไปแล้ว"""


# ------------------------------------------------------------------ FRAME

@dataclass
class Frame:
    """หนึ่ง message ของโปรโตคอล NEXUS"""

    ftype: int
    start_line: str
    headers: dict = field(default_factory=dict)
    payload: bytes = b""
    req_id: int = 0
    flags: int = 0

    # ---------- ตัวช่วยสร้าง frame แต่ละชนิด ----------
    @staticmethod
    def request(method: str, target: str = "*", headers: dict | None = None,
                payload: bytes = b"", req_id: int = 0, flags: int = 0) -> "Frame":
        return Frame(T_REQUEST, f"{method} {target} {PROTO_ID}",
                     dict(headers or {}), payload, req_id, flags)

    @staticmethod
    def response(code: int, headers: dict | None = None, payload: bytes = b"",
                 req_id: int = 0, flags: int = 0) -> "Frame":
        return Frame(T_RESPONSE, f"{PROTO_ID} {code} {phrase(code)}",
                     dict(headers or {}), payload, req_id, flags)

    @staticmethod
    def event(name: str, headers: dict | None = None, payload: bytes = b"") -> "Frame":
        return Frame(T_EVENT, f"EVENT {name} {PROTO_ID}",
                     dict(headers or {}), payload, 0, 0)

    # ---------- อ่านค่าจาก start-line ----------
    @property
    def method(self) -> str:
        return self.start_line.split(" ", 1)[0].upper()

    @property
    def target(self) -> str:
        parts = self.start_line.split(" ")
        return parts[1] if len(parts) > 1 else "*"

    @property
    def code(self) -> int:
        """status code (ใช้กับ frame ชนิด RESPONSE เท่านั้น)"""
        try:
            return int(self.start_line.split(" ")[1])
        except (IndexError, ValueError):
            return 0

    @property
    def phrase(self) -> str:
        parts = self.start_line.split(" ", 2)
        return parts[2] if len(parts) > 2 else ""

    @property
    def event_name(self) -> str:
        parts = self.start_line.split(" ")
        return parts[1] if len(parts) > 1 else ""

    # ---------- header helper (ไม่สนตัวพิมพ์เล็ก/ใหญ่) ----------
    def get(self, key: str, default=None):
        lk = key.lower()
        for k, v in self.headers.items():
            if k.lower() == lk:
                return v
        return default

    def geti(self, key: str, default: int = 0) -> int:
        try:
            return int(self.get(key, default))
        except (TypeError, ValueError):
            return default

    def text(self) -> str:
        return self.payload.decode("utf-8", errors="replace")

    # ---------- แสดงผลสวย ๆ ตอน demo ----------
    def flag_str(self) -> str:
        names = [n for bit, n in FLAG_NAMES if self.flags & bit]
        return "|".join(names) if names else "-"

    def summary(self) -> str:
        return (f"[{TYPE_NAMES.get(self.ftype, '?')} id={self.req_id} "
                f"flags={self.flag_str()} plen={len(self.payload)}] {self.start_line}")

    def pretty(self) -> str:
        """พิมพ์ทั้ง frame แบบอ่านง่าย ใช้ตอนเปิดโหมด trace"""
        lines = [self.summary()]
        for k, v in self.headers.items():
            lines.append(f"    {k}: {v}")
        if self.payload:
            ctype = self.get("Content-Type", "") or ""
            if ctype.startswith("text") or self.ftype == T_EVENT:
                body = self.text()
                lines.append("    | " + (body[:200] + "..." if len(body) > 200 else body))
            else:
                lines.append(f"    | <binary {len(self.payload)} bytes>")
        return "\n".join(lines)


# --------------------------------------------------------- ENCODE / DECODE

def encode(frame: Frame, allow_compress: bool = False) -> bytes:
    """แปลง Frame -> bytes พร้อมส่งลง socket"""
    payload = frame.payload
    flags = frame.flags

    # บีบอัดเฉพาะเมื่อคุ้ม (payload ใหญ่พอ และอีกฝั่งบอกว่ารองรับ)
    if allow_compress and len(payload) >= COMPRESS_THRESHOLD and not (flags & F_COMPRESSED):
        packed = zlib.compress(payload, 6)
        if len(packed) < len(payload):
            payload = packed
            flags |= F_COMPRESSED

    head_lines = [frame.start_line]
    for k, v in frame.headers.items():
        head_lines.append(f"{k}: {v}")
    head_block = ("\r\n".join(head_lines) + "\r\n\r\n").encode("utf-8")

    if len(head_block) > MAX_HEADER:
        raise NexusError(400, "header block too large")
    if len(payload) > MAX_PAYLOAD:
        raise NexusError(413, "payload exceeds per-frame limit")

    return (FRAME_HEADER.pack(MAGIC, PROTO_VERSION, frame.ftype, flags,
                              frame.req_id & 0xFFFFFFFF,
                              len(head_block), len(payload))
            + head_block + payload)


def decode(fixed: bytes, head_block: bytes, payload: bytes) -> Frame:
    """ประกอบ 3 ส่วนที่อ่านมาจาก socket กลับเป็น Frame"""
    magic, ver, ftype, flags, req_id, _hlen, _plen = FRAME_HEADER.unpack(fixed)

    if magic != MAGIC:
        raise NexusError(400, f"bad magic {magic!r}")
    if ver != PROTO_VERSION:
        raise NexusError(426, f"protocol version {ver} not supported")
    if ftype not in TYPE_NAMES:
        raise NexusError(400, f"unknown frame type 0x{ftype:02x}")

    if flags & F_COMPRESSED:
        try:
            payload = zlib.decompress(payload)
        except zlib.error as exc:
            raise NexusError(400, f"zlib error: {exc}", req_id, fatal=False) from exc
        flags &= ~F_COMPRESSED

    text = head_block.decode("utf-8", errors="replace")
    lines = text.split("\r\n")
    start_line = lines[0] if lines else ""
    if not start_line:
        raise NexusError(400, "missing start-line", req_id, fatal=False)

    # ตรวจรูปแบบ start-line ให้เคร่งครัด
    # REQUEST / EVENT ต้องมี 3 token พอดี  -> METHOD TARGET NEXUS/1.0
    # (กฎนี้ทำให้ target ที่มีช่องว่างปนมาถูกปฏิเสธ ไม่ถูกตีความผิดเป็น target สั้น ๆ)
    parts = start_line.split(" ")
    if ftype in (T_REQUEST, T_EVENT):
        if len(parts) != 3 or parts[2] != PROTO_ID:
            raise NexusError(400, f"malformed start-line: {start_line!r}", req_id, fatal=False)
    elif ftype == T_RESPONSE:
        if len(parts) < 3 or parts[0] != PROTO_ID or not parts[1].isdigit():
            raise NexusError(400, f"malformed status-line: {start_line!r}", req_id, fatal=False)

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            break
        if ":" not in line:
            raise NexusError(400, f"malformed header line: {line!r}", req_id, fatal=False)
        k, v = line.split(":", 1)
        headers[k.strip()] = v.strip()

    return Frame(ftype, start_line, headers, payload, req_id, flags)


# ------------------------------------------------------------ SOCKET  I/O

def recv_exact(sock, n: int) -> bytes:
    """อ่านให้ครบ n ไบต์ - จำเป็นมากเพราะ TCP เป็น stream ไม่ใช่ message"""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionClosed("peer closed connection")
        buf += chunk
    return bytes(buf)


def read_frame(sock) -> Frame:
    """อ่าน 1 frame จาก socket (blocking)"""
    fixed = recv_exact(sock, FRAME_HEADER_SIZE)
    _, _, _, _, req_id, hlen, plen = FRAME_HEADER.unpack(fixed)

    # ความยาวเกินเพดาน = อ่านต่อไม่ได้ เพราะไม่รู้ว่า frame ถัดไปเริ่มตรงไหน (fatal)
    if hlen > MAX_HEADER:
        raise NexusError(400, f"header length {hlen} > {MAX_HEADER}", req_id)
    if plen > MAX_PAYLOAD:
        raise NexusError(413, f"payload length {plen} > {MAX_PAYLOAD}", req_id)

    head_block = recv_exact(sock, hlen) if hlen else b""
    payload = recv_exact(sock, plen) if plen else b""
    return decode(fixed, head_block, payload)


def send_frame(sock, frame: Frame, lock=None, allow_compress: bool = False) -> int:
    """
    ส่ง 1 frame ลง socket
    lock จำเป็นเมื่อมีหลาย thread เขียนลง socket เดียวกัน (server push + response)
    """
    data = encode(frame, allow_compress)
    if lock is not None:
        with lock:
            sock.sendall(data)
    else:
        sock.sendall(data)
    return len(data)


# ------------------------------------------------------------ CRYPTO  UTIL

def secret_of(password: str) -> bytes:
    """
    shared secret = SHA-256(password)
    server เก็บแค่ค่านี้ ไม่เก็บรหัสผ่านจริง และรหัสผ่านไม่เคยวิ่งบนสาย
    """
    return hashlib.sha256(password.encode("utf-8")).digest()


def make_proof(secret: bytes, nonce: str, user: str) -> str:
    """ฝั่ง client คำนวณคำตอบของ challenge: HMAC-SHA256(secret, nonce|user)"""
    msg = f"{nonce}|{user}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_proof(secret: bytes, nonce: str, user: str, proof: str) -> bool:
    """ฝั่ง server ตรวจคำตอบ ใช้ compare_digest กัน timing attack"""
    return hmac.compare_digest(make_proof(secret, nonce, user), (proof or "").lower())


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------------- DISPLAY

def hexdump(data: bytes, limit: int = 64) -> str:
    """hexdump สั้น ๆ ไว้โชว์ตอน demo ว่า frame จริง ๆ หน้าตาเป็นไบต์แบบไหน"""
    out = []
    view = data[:limit]
    for off in range(0, len(view), 16):
        row = view[off:off + 16]
        hx = " ".join(f"{b:02x}" for b in row).ljust(47)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        out.append(f"    {off:04x}  {hx}  |{asc}|")
    if len(data) > limit:
        out.append(f"    ... ({len(data) - limit} more bytes)")
    return "\n".join(out)

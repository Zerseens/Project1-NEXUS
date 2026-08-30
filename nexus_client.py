# -*- coding: utf-8 -*-
"""
NEXUS/1.0 Client
================
แบ่งเป็น 2 ชั้น
  1) class NexusClient  - ไลบรารีพูดคุยตามโปรโตคอล (เอาไปใช้ในโปรแกรมอื่นได้)
  2) class NexusShell   - หน้าจอโต้ตอบ (REPL) สำหรับ demo

จุดเด่นของฝั่ง client
  - มี reader thread แยกต่างหาก จึงรับ EVENT ที่ server push มาได้ทันที
    แม้ผู้ใช้กำลังพิมพ์คำสั่งอื่นอยู่
  - จับคู่ response กับ request ด้วย REQ_ID ทำให้ยิงหลายคำขอพร้อมกันได้
  - พิมพ์ status code + status phrase ของทุก message ที่รับ/ส่ง (ตามโจทย์ข้อ 2)

วิธีรัน:
    python nexus_client.py                                  # โหมดโต้ตอบ
    python nexus_client.py --user alice --password alice123
    python nexus_client.py --discover                       # หา server ด้วย UDP
    python nexus_client.py --user bob --password bob123 \
           --exec "join #general" --exec "say #general hi" --exec "quit"
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import socket
import sys
import threading
import time

import nexus_protocol as P
from nexus_console import C, banner, code_color, log, paint, setup

CLIENT_CAPS = "zlib,chunked,range,events,auth-hmac"


# =========================================================== ชั้นที่ 1: LIB

class NexusClient:
    """ไลบรารีฝั่ง client ของโปรโตคอล NEXUS"""

    def __init__(self, host: str, port: int, trace: bool = False, quiet: bool = False):
        self.host = host
        self.port = port
        self.trace = trace
        self.quiet = quiet

        self.sock: socket.socket | None = None
        self.send_lock = threading.Lock()
        self.pending: dict[int, queue.Queue] = {}
        self.pending_lock = threading.Lock()
        self.events: queue.Queue = queue.Queue()
        self.pongs: queue.Queue = queue.Queue()

        self._next_id = 0
        self._id_lock = threading.Lock()
        self.reader: threading.Thread | None = None
        self.alive = False
        self.server_caps: set[str] = set()
        self.user: str | None = None
        self.rooms: set[str] = set()
        self.counters = {"sent": 0, "recv": 0, "events": 0}

    # ------------------------------------------------------------ helper

    def _new_id(self) -> int:
        with self._id_lock:
            self._next_id += 1
            return self._next_id

    @property
    def compress_ok(self) -> bool:
        return "zlib" in self.server_caps

    def show_out(self, frame: P.Frame) -> None:
        if self.quiet:
            return
        head = paint("-->", C.CYAN)
        body = paint(f"{frame.method} {frame.target}", C.BOLD)
        log(f"{head} {body}  " + paint(f"id={frame.req_id} flags={frame.flag_str()} "
                                       f"len={len(frame.payload)}", C.GREY))
        if self.trace:
            for line in frame.pretty().splitlines()[1:]:
                print(paint(line, C.GREY), flush=True)
            print(paint(P.hexdump(P.encode(frame)), C.GREY), flush=True)

    def show_in(self, frame: P.Frame) -> None:
        if self.quiet:
            return
        head = paint("<--", C.MAGENTA)
        if frame.ftype == P.T_RESPONSE:
            col = code_color(frame.code)
            body = (paint(f"{frame.code} {frame.phrase}", col, C.BOLD)
                    + paint(f"  <{P.status_class(frame.code)}>", C.GREY))
            detail = frame.get("Detail")
            if detail:
                body += paint(f"  detail={detail}", C.YELLOW)
        else:
            body = paint(f"EVENT {frame.event_name}", C.MAGENTA)
        log(f"{head} {body}  " + paint(f"id={frame.req_id} flags={frame.flag_str()} "
                                       f"len={len(frame.payload)}", C.GREY))
        if self.trace:
            for line in frame.pretty().splitlines()[1:]:
                print(paint(line, C.GREY), flush=True)

    # ------------------------------------------------------------ connect

    def connect(self, timeout: float = 8.0) -> None:
        self.sock = socket.create_connection((self.host, self.port), timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.settimeout(None)
        self.alive = True
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()

    def close(self) -> None:
        self.alive = False
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    # -------------------------------------------------------- reader loop

    def _read_loop(self) -> None:
        """
        thread นี้ทำงานตลอดเวลา: อ่าน frame ที่เข้ามาแล้วแจกจ่าย
          - RESPONSE -> ส่งเข้าคิวของ req_id นั้น ๆ (multiplexing)
          - EVENT    -> ส่งเข้าคิว event ให้ shell พิมพ์ออกจอ
          - PING     -> ตอบ PONG อัตโนมัติ (keepalive)
        """
        try:
            while self.alive:
                frame = P.read_frame(self.sock)
                self.counters["recv"] += 1

                if frame.ftype == P.T_PING:
                    P.send_frame(self.sock, P.Frame(P.T_PONG, "PONG", {}, b"", frame.req_id),
                                 self.send_lock)
                    continue
                if frame.ftype == P.T_PONG:
                    self.pongs.put(time.perf_counter())
                    continue
                if frame.ftype == P.T_EVENT:
                    self.counters["events"] += 1
                    self.events.put(frame)
                    continue

                with self.pending_lock:
                    q = self.pending.get(frame.req_id)
                if q is not None:
                    q.put(frame)
                else:
                    self.events.put(frame)          # response ที่ไม่มีใครรอ
        except (P.ConnectionClosed, OSError, P.NexusError):
            pass
        finally:
            self.alive = False
            self.events.put(P.Frame.event("DISCONNECTED", {"Reason": "link closed"}))

    # ------------------------------------------------------- ส่ง / รับ frame

    def send(self, frame: P.Frame) -> None:
        if not self.alive or self.sock is None:
            raise ConnectionError("not connected")
        P.send_frame(self.sock, frame, self.send_lock, self.compress_ok)
        self.counters["sent"] += 1
        self.show_out(frame)

    def begin(self, method: str, target: str = "*", headers: dict | None = None,
              payload: bytes = b"", flags: int = 0) -> int:
        """ส่ง request และคืน req_id ไว้รอผลทีหลัง (ทำให้ pipeline ได้)"""
        req_id = self._new_id()
        with self.pending_lock:
            self.pending[req_id] = queue.Queue()
        self.send(P.Frame.request(method, target, headers, payload, req_id, flags))
        return req_id

    def wait(self, req_id: int, timeout: float = 20.0) -> P.Frame:
        with self.pending_lock:
            q = self.pending.get(req_id)
        if q is None:
            raise KeyError(f"no pending request {req_id}")
        try:
            frame = q.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError(f"no response for request {req_id}") from None
        self.show_in(frame)
        return frame

    def done(self, req_id: int) -> None:
        with self.pending_lock:
            self.pending.pop(req_id, None)

    def call(self, method: str, target: str = "*", headers: dict | None = None,
             payload: bytes = b"", timeout: float = 20.0) -> P.Frame:
        """ยิง request 1 ครั้งแล้วรอคำตอบ 1 frame"""
        req_id = self.begin(method, target, headers, payload)
        try:
            return self.wait(req_id, timeout)
        finally:
            self.done(req_id)

    # ------------------------------------------------ ขั้นตอนเปิดการเชื่อมต่อ

    def hello(self) -> P.Frame:
        res = self.call("HELLO", "*", {"Proto": P.PROTO_ID,
                                       "Capabilities": CLIENT_CAPS,
                                       "Client": "nexus-cli/1.0",
                                       "Platform": sys.platform})
        if res.code == 200:
            self.server_caps = {c.strip() for c in (res.get("Capabilities", "") or "").split(",")}
        return res

    def auth(self, user: str, password: str) -> P.Frame:
        """
        ยืนยันตัวตนแบบ challenge-response 2 รอบ
          รอบ 1: ขอ nonce            -> server ตอบ 101 Challenge Issued
          รอบ 2: ส่ง HMAC ของ nonce  -> server ตอบ 200 OK หรือ 401 Unauthorized
        รหัสผ่านจริงไม่เคยถูกส่งออกไปบนสาย
        """
        res = self.call("AUTH", "*", {"User": user})
        if res.code != 101:
            return res
        nonce = res.get("Nonce", "")
        proof = P.make_proof(P.secret_of(password), nonce, user)
        res2 = self.call("AUTH", "*", {"User": user, "Proof": proof,
                                       "Algorithm": "HMAC-SHA256"})
        if res2.code == 200:
            self.user = user
        return res2

    # ------------------------------------------------------------ ไฟล์

    def upload(self, room: str, path: str, overwrite: bool = False,
               progress=None) -> P.Frame:
        with open(path, "rb") as fh:
            data = fh.read()
        name = os.path.basename(path)
        digest = P.sha256_hex(data)

        req_id = self.begin("PUT", room, {"Name": name, "Length": str(len(data)),
                                          "SHA256": digest,
                                          "Overwrite": "yes" if overwrite else "no",
                                          "Content-Type": "application/octet-stream"})
        try:
            res = self.wait(req_id)
            if res.code != 100:                      # ไม่ได้ไฟเขียว -> จบเลย
                return res

            total = len(data)
            sent = 0
            while True:
                chunk = data[sent:sent + P.CHUNK_SIZE]
                sent += len(chunk)
                last = sent >= total
                self.send(P.Frame.request("DATA", room, {"Seq": str(sent // P.CHUNK_SIZE)},
                                          chunk, req_id,
                                          P.F_END if last else P.F_MORE))
                if progress:
                    progress(sent, total)
                if last:
                    break
            return self.wait(req_id, timeout=60.0)
        finally:
            self.done(req_id)

    def download(self, room: str, name: str, resume_from: int = 0,
                 known_sha: str | None = None) -> tuple[P.Frame, bytes]:
        headers = {"Name": name}
        if resume_from:
            headers["Range"] = f"bytes={resume_from}-"
        if known_sha:
            headers["If-None-Match"] = known_sha

        req_id = self.begin("GET", room, headers)
        try:
            head = self.wait(req_id)
            if head.code >= 300 or not (head.flags & P.F_MORE):
                return head, b""

            buf = bytearray()
            chunks = 0
            while True:
                frame = self.wait(req_id, timeout=60.0) if self.trace else self._wait_quiet(req_id)
                buf += frame.payload
                chunks += 1
                if frame.flags & P.F_END:
                    break
            if not self.quiet:
                log(paint(f"    received {len(buf)} bytes in {chunks} data frame(s)", C.GREY))
            return head, bytes(buf)
        finally:
            self.done(req_id)

    def _wait_quiet(self, req_id: int, timeout: float = 60.0) -> P.Frame:
        """รอ data frame โดยไม่พิมพ์ทีละ chunk (ไม่งั้นจอรก)"""
        with self.pending_lock:
            q = self.pending.get(req_id)
        try:
            return q.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError("chunk timeout") from None


# ===================================================== UDP SERVICE DISCOVERY

def discover(udp_port: int = P.DEFAULT_UDP_PORT, wait: float = 1.5) -> list[dict]:
    """
    ค้นหา NEXUS server ใน LAN ด้วย UDP broadcast
    ใช้ UDP เพราะต้องส่งหาเครื่องที่ยังไม่รู้จัก IP พร้อมกันทั้ง subnet
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(0.3)

    probe = b"NEXUS-DISCOVER " + P.PROTO_ID.encode()
    for dest in ("255.255.255.255", "127.0.0.1"):
        try:
            sock.sendto(probe, (dest, udp_port))
        except OSError:
            pass
    log(f"UDP broadcast -> 255.255.255.255:{udp_port}  (waiting {wait}s)", C.CYAN)

    found, seen = [], set()
    deadline = time.time() + wait
    while time.time() < deadline:
        try:
            data, peer = sock.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            break
        if not data.startswith(b"NEXUS-OFFER "):
            continue
        try:
            info = json.loads(data[len(b"NEXUS-OFFER "):].decode("utf-8"))
        except ValueError:
            continue
        key = (peer[0], info.get("tcp_port"))
        if key in seen:
            continue
        seen.add(key)
        info["host"] = peer[0]
        found.append(info)
    sock.close()
    return found


# ========================================================= ชั้นที่ 2: SHELL

HELP = """
คำสั่งที่ใช้ได้
  discover               ค้นหา server ใน LAN ด้วย UDP broadcast
  login <user> <pass>    ยืนยันตัวตน (challenge-response)
  rooms                  ดูรายชื่อห้องทั้งหมด
  join <#room>           เข้าห้อง
  leave <#room>          ออกจากห้อง
  say <#room> <text>     ส่งข้อความเข้าห้อง (server จะ push ให้คนอื่น)
  who <#room>            ดูสมาชิกในห้อง
  ls <#room>             ดูไฟล์ในห้อง
  put <#room> <file>     อัปโหลดไฟล์  (เติม ! ท้ายคำสั่งเพื่อเขียนทับ)
  get <#room> <name> [as <outfile>]      ดาวน์โหลดไฟล์
  resume <#room> <name> <offset> <out>   ดาวน์โหลดต่อจาก byte ที่ระบุ (206)
  del <#room> <name>     ลบไฟล์
  stat                   ดูสถิติ server
  ping                   วัด round-trip time
  burst <n>              ยิง n คำขอรัว ๆ เพื่อทดสอบ rate limit (429)
  trace on|off           เปิด/ปิดการแสดง frame ดิบ + hexdump
  help                   แสดงคำสั่งนี้
  quit                   ส่ง BYE แล้วออก
"""


class NexusShell:

    def __init__(self, client: NexusClient, args):
        self.cli = client
        self.args = args
        self.running = True

    # ---------------------------------------------------- แสดง EVENT ที่ push มา

    def event_pump(self) -> None:
        while self.running:
            try:
                ev = self.cli.events.get(timeout=0.3)
            except queue.Empty:
                continue

            if ev.ftype != P.T_EVENT:
                log(paint(f"<-- orphan {ev.start_line}", C.YELLOW))
                continue

            name = ev.event_name
            room = ev.get("Room", "")
            tag = paint(f"[{name}]", C.MAGENTA, C.BOLD)

            if name == "MESSAGE":
                who = paint(ev.get("From", "?"), C.GREEN, C.BOLD)
                print(f"\n{tag} {paint(room, C.CYAN)} {who}: {ev.text()}", flush=True)
            elif name in ("JOINED", "LEFT"):
                print(f"\n{tag} {paint(room, C.CYAN)} "
                      f"{ev.get('User', '?')} {'เข้าห้อง' if name == 'JOINED' else 'ออกจากห้อง'}",
                      flush=True)
            elif name in ("FILE_ADDED", "FILE_REMOVED"):
                print(f"\n{tag} {paint(room, C.CYAN)} {ev.get('User', '?')} "
                      f"-> {ev.get('Name', '?')} ({ev.get('Length', '?')} bytes)", flush=True)
            elif name == "SHUTDOWN":
                print(f"\n{paint('[SHUTDOWN] server กำลังปิด', C.RED, C.BOLD)}", flush=True)
                self.running = False
            elif name == "DISCONNECTED":
                print(f"\n{paint('[DISCONNECTED] การเชื่อมต่อขาด', C.RED, C.BOLD)}", flush=True)
                self.running = False
            else:
                print(f"\n{tag} {ev.headers}", flush=True)

    # ---------------------------------------------------------- run command

    def run(self, line: str) -> None:
        parts = line.strip().split()
        if not parts:
            return
        cmd, rest = parts[0].lower(), parts[1:]
        cli = self.cli

        if cmd in ("quit", "exit", "bye"):
            try:
                cli.call("BYE", "*", {"Reason": "user requested"}, timeout=3.0)
            except Exception:
                pass
            self.running = False

        elif cmd == "help":
            print(HELP)

        elif cmd == "discover":
            servers = discover(self.args.udp_port)
            if not servers:
                log("ไม่พบ server", C.YELLOW)
            for s in servers:
                log(f"พบ {paint(s['name'], C.BOLD)} ที่ {s['host']}:{s['tcp_port']} "
                    f"clients={s['clients']}/{s['max_clients']} rooms={','.join(s['rooms'])}",
                    C.GREEN)

        elif cmd == "login":
            if len(rest) < 2:
                log("ใช้: login <user> <password>", C.YELLOW)
                return
            res = cli.auth(rest[0], rest[1])
            if res.code == 200:
                log(f"เข้าสู่ระบบสำเร็จเป็น {paint(rest[0], C.BOLD)} "
                    f"(role={res.get('Role')})", C.GREEN)

        elif cmd == "rooms":
            res = cli.call("ROOMS")
            if res.code == 200:
                for r in json.loads(res.text()):
                    print(f"    {r['room']:<14} members={r['members']:<3} files={r['files']}")

        elif cmd in ("join", "leave"):
            if not rest:
                log(f"ใช้: {cmd} <#room>", C.YELLOW)
                return
            res = cli.call(cmd.upper(), rest[0])
            if res.code == 200:
                cli.rooms.add(rest[0]) if cmd == "join" else cli.rooms.discard(rest[0])

        elif cmd == "say":
            if len(rest) < 2:
                log("ใช้: say <#room> <ข้อความ>", C.YELLOW)
                return
            cli.call("SAY", rest[0], {"Content-Type": "text/plain; charset=utf-8"},
                     " ".join(rest[1:]).encode("utf-8"))

        elif cmd == "who":
            res = cli.call("WHO", rest[0] if rest else "#general")
            if res.code == 200:
                for p in json.loads(res.text()):
                    print(f"    {p['user']:<12} sid={p['sid']:<4} {p['addr']:<22} "
                          f"online {p['online_for']}s")

        elif cmd == "ls":
            res = cli.call("LIST", rest[0] if rest else "#general")
            if res.code == 200:
                for f in json.loads(res.text()):
                    print(f"    {f['name']:<28} {f['size']:>9} B  "
                          f"{f['sha256'][:12]}..  by {f['owner']}  {f['uploaded']}")
            elif res.code == 204:
                log("ห้องนี้ยังไม่มีไฟล์", C.GREY)

        elif cmd == "put":
            overwrite = line.rstrip().endswith("!")
            args2 = [a for a in rest if a != "!"]
            if args2 and args2[-1].endswith("!"):
                args2[-1] = args2[-1][:-1]
            if len(args2) < 2:
                log("ใช้: put <#room> <path/to/file>", C.YELLOW)
                return
            path = " ".join(args2[1:])
            if not os.path.isfile(path):
                log(f"ไม่พบไฟล์ {path}", C.RED)
                return
            t0 = time.time()
            res = cli.upload(args2[0], path, overwrite)
            if res.code == 201:
                log(f"อัปโหลดสำเร็จ {res.get('Name')} {res.get('Length')} bytes "
                    f"ใน {time.time() - t0:.2f}s (sha256 ตรงกัน)", C.GREEN)

        elif cmd == "get":
            if len(rest) < 2:
                log("ใช้: get <#room> <name> [as <outfile>]", C.YELLOW)
                return
            out = rest[3] if len(rest) >= 4 and rest[2] == "as" else rest[1]
            head, data = cli.download(rest[0], rest[1])
            if head.code in (200, 206):
                actual = P.sha256_hex(data)
                ok = actual == head.get("SHA256")
                with open(out, "wb") as fh:
                    fh.write(data)
                log(f"บันทึกเป็น {out} ({len(data)} bytes) - "
                    f"ตรวจ sha256: {'ตรงกัน' if ok else 'ไม่ตรง!'}",
                    C.GREEN if ok else C.RED)

        elif cmd == "resume":
            if len(rest) < 4:
                log("ใช้: resume <#room> <name> <offset> <outfile>", C.YELLOW)
                return
            head, data = cli.download(rest[0], rest[1], resume_from=int(rest[2]))
            if head.code == 206:
                with open(rest[3], "wb") as fh:
                    fh.write(data)
                log(f"ได้ส่วนที่ขาด {len(data)} bytes  "
                    f"({head.get('Content-Range')}) -> {rest[3]}", C.GREEN)

        elif cmd == "del":
            if len(rest) < 2:
                log("ใช้: del <#room> <name>", C.YELLOW)
                return
            cli.call("DEL", rest[0], {"Name": rest[1]})

        elif cmd == "stat":
            res = cli.call("STAT")
            if res.code == 200:
                print(paint(res.text(), C.GREY))

        elif cmd == "ping":
            # วัด round-trip time จริง ๆ ด้วย frame ชนิด PING/PONG
            while not cli.pongs.empty():
                cli.pongs.get_nowait()
            t0 = time.perf_counter()
            P.send_frame(cli.sock, P.Frame(P.T_PING, "PING", {}, b"probe", 0), cli.send_lock)
            try:
                t1 = cli.pongs.get(timeout=5.0)
                log(f"PING -> PONG round-trip = {(t1 - t0) * 1000:.2f} ms", C.CYAN)
            except queue.Empty:
                log("ไม่ได้รับ PONG ภายใน 5 วินาที", C.RED)

        elif cmd == "burst":
            n = int(rest[0]) if rest else 40
            log(f"ยิง ROOMS {n} ครั้งรวดเดียว เพื่อทดสอบ rate limit...", C.YELLOW)
            ids = [cli.begin("ROOMS") for _ in range(n)]
            codes = {}
            for rid in ids:
                try:
                    code = cli.wait(rid, timeout=10.0).code
                except TimeoutError:
                    code = 0
                codes[code] = codes.get(code, 0) + 1
                cli.done(rid)
            log(f"สรุปผล: {codes}   (429 = โดน rate limit ตามคาด)", C.BOLD)

        elif cmd == "trace":
            cli.trace = (rest[0].lower() == "on") if rest else not cli.trace
            log(f"trace = {'on' if cli.trace else 'off'}", C.CYAN)

        else:
            log(f"ไม่รู้จักคำสั่ง {cmd!r} (พิมพ์ help)", C.YELLOW)

    # ---------------------------------------------------------------- loop

    def interactive(self) -> None:
        print(HELP)
        while self.running and self.cli.alive:
            try:
                line = input(paint("nexus> ", C.BOLD, C.CYAN))
            except (EOFError, KeyboardInterrupt):
                print()
                break
            try:
                self.run(line)
            except (TimeoutError, ConnectionError) as err:
                log(f"ผิดพลาด: {err}", C.RED)
            except Exception as err:
                log(f"ผิดพลาด: {err!r}", C.RED)
        self.running = False


# --------------------------------------------------------------------- CLI

def main() -> int:
    setup()
    ap = argparse.ArgumentParser(description="NEXUS/1.0 client")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=P.DEFAULT_TCP_PORT)
    ap.add_argument("--udp-port", type=int, default=P.DEFAULT_UDP_PORT)
    ap.add_argument("--user")
    ap.add_argument("--password")
    ap.add_argument("--trace", action="store_true", help="แสดง frame ดิบ + hexdump")
    ap.add_argument("--discover", action="store_true",
                    help="ค้นหา server ด้วย UDP แล้วต่อไปยังเครื่องแรกที่เจอ")
    ap.add_argument("--exec", dest="commands", action="append", default=[],
                    help="สั่งคำสั่งอัตโนมัติ (ใส่ซ้ำได้หลายครั้ง)")
    args = ap.parse_args()

    banner(f"NEXUS CLIENT  |  {P.PROTO_ID}", "พิมพ์ help เพื่อดูคำสั่งทั้งหมด")

    host, port = args.host, args.port
    if args.discover:
        servers = discover(args.udp_port)
        if not servers:
            log("ไม่พบ server ใน LAN", C.RED)
            return 1
        host, port = servers[0]["host"], servers[0]["tcp_port"]
        log(f"เลือก {servers[0]['name']} ที่ {host}:{port}", C.GREEN)

    cli = NexusClient(host, port, trace=args.trace)
    try:
        cli.connect()
    except OSError as err:
        log(f"เชื่อมต่อ {host}:{port} ไม่ได้: {err}", C.RED)
        return 1
    log(f"TCP connected -> {host}:{port}", C.GREEN)

    shell = NexusShell(cli, args)
    threading.Thread(target=shell.event_pump, daemon=True).start()

    try:
        cli.hello()
        if args.user and args.password:
            cli.auth(args.user, args.password)

        for command in args.commands:
            log(paint(f"$ {command}", C.BOLD))
            shell.run(command)
            time.sleep(0.15)

        if not args.commands:
            shell.interactive()
    finally:
        shell.running = False
        cli.close()
        log(f"ปิดการเชื่อมต่อ  frames sent={cli.counters['sent']} "
            f"recv={cli.counters['recv']} events={cli.counters['events']}", C.GREY)
    return 0


if __name__ == "__main__":
    sys.exit(main())

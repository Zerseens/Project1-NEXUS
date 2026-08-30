# -*- coding: utf-8 -*-
"""
NEXUS/1.0 Protocol Probe - ชุดทดสอบความถูกต้องของโปรโตคอล
==========================================================
เครื่องมือนี้ยิง request ทั้งแบบถูกต้องและแบบ "จงใจทำผิด" เข้าไปที่ server
แล้วตรวจว่า server ตอบ status code ตรงตามที่สเปกกำหนดหรือไม่

ใช้ตอน demo เพื่อแสดงว่า:
  - โปรโตคอลจัดการกรณีผิดพลาดได้ครบทุกคลาส (4xx / 5xx)
  - server ไม่ล้มเมื่อเจอ frame ที่ผิดรูปแบบ (robustness)

วิธีรัน (ต้องเปิด server ไว้ก่อน):
    python nexus_probe.py
    python nexus_probe.py --host 127.0.0.1 --port 52001
    python nexus_probe.py --no-capacity      # ข้ามการทดสอบ 503
"""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import time

import nexus_protocol as P
from nexus_client import NexusClient
from nexus_console import C, banner, code_color, log, paint, setup

HOST = "127.0.0.1"
PORT = P.DEFAULT_TCP_PORT

RESULTS: list[tuple[str, str, str, bool, str]] = []


# ------------------------------------------------------------------ helpers

def record(name: str, expect, got, note: str = "") -> bool:
    """บันทึกผลการทดสอบ 1 ข้อ"""
    expects = expect if isinstance(expect, (list, tuple)) else [expect]
    ok = got in expects
    exp_txt = "/".join(str(e) for e in expects)
    RESULTS.append((name, exp_txt, str(got), ok, note))

    mark = paint(" PASS ", C.GREEN, C.BOLD) if ok else paint(" FAIL ", C.RED, C.BOLD)
    got_txt = paint(f"{got} {P.phrase(got) if isinstance(got, int) else ''}".strip(),
                    code_color(got) if isinstance(got, int) else "")
    print(f"  {mark} {name:<44} expect={exp_txt:<9} got={got_txt} "
          f"{paint(note, C.GREY)}", flush=True)
    return ok


def raw_send(payload: bytes, read_reply: bool = True) -> int:
    """
    เปิด TCP ใหม่แล้วยัด "ไบต์ดิบ" ที่จงใจผิดรูปแบบเข้าไปตรง ๆ
    คืน status code ที่ server ตอบกลับ (0 = ปิดการเชื่อมต่อเงียบ ๆ)
    """
    try:
        sock = socket.create_connection((HOST, PORT), 5)
        sock.settimeout(5)
        sock.sendall(payload)
        if not read_reply:
            sock.close()
            return -1
        frame = P.read_frame(sock)
        sock.close()
        return frame.code
    except (P.ConnectionClosed, OSError, P.NexusError):
        return 0


def fresh(user: str | None = "alice", password: str = "alice123",
          do_hello: bool = True) -> NexusClient:
    """สร้าง connection ใหม่ที่พร้อมใช้งาน (ปิดเสียง log เพื่อไม่ให้จอรก)"""
    cli = NexusClient(HOST, PORT, quiet=True)
    cli.connect()
    if do_hello:
        cli.hello()
    if user:
        cli.auth(user, password)
    return cli


# =========================================================================
#  กลุ่มที่ 1 - ความถูกต้องระดับ FRAME (ยิงไบต์ดิบเข้าไปเลย)
# =========================================================================

def group_framing() -> None:
    print(paint("\n[1] Frame-level validation - ส่งไบต์ที่ผิดรูปแบบเข้าไปตรง ๆ", C.BOLD, C.CYAN))

    good = P.encode(P.Frame.request("HELLO", "*", {"Proto": P.PROTO_ID}, req_id=1))

    # magic ไม่ใช่ b"NX"
    record("magic bytes ผิด (XX แทน NX)", 400, raw_send(b"XX" + good[2:]),
           "server ต้องปฏิเสธทันที")

    # version ไม่ใช่ 1
    bad_ver = bytearray(good)
    bad_ver[2] = 9
    record("protocol version ไม่รองรับ (v9)", 426, raw_send(bytes(bad_ver)),
           "Upgrade Required")

    # frame type ที่ไม่มีในสเปก
    bad_type = bytearray(good)
    bad_type[3] = 0x7F
    record("frame type ไม่รู้จัก (0x7f)", 400, raw_send(bytes(bad_type)))

    # อ้างว่า header ยาวเกินเพดาน 8 KiB
    over_h = P.FRAME_HEADER.pack(P.MAGIC, 1, P.T_REQUEST, 0, 1, 60000, 0)
    record("header length เกินเพดาน (60000)", 400, raw_send(over_h),
           f"MAX_HEADER={P.MAX_HEADER}")

    # อ้างว่า payload ยาวเกินเพดาน 1 MiB
    over_p = P.FRAME_HEADER.pack(P.MAGIC, 1, P.T_REQUEST, 0, 1, 0, 99_000_000)
    record("payload length เกินเพดาน (99 MB)", 413, raw_send(over_p),
           f"MAX_PAYLOAD={P.MAX_PAYLOAD}")

    # header block ที่ไม่มีเครื่องหมาย :
    head = b"HELLO * NEXUS/1.0\r\nThisLineHasNoColon\r\n\r\n"
    bad_head = P.FRAME_HEADER.pack(P.MAGIC, 1, P.T_REQUEST, 0, 1, len(head), 0) + head
    record("header line ไม่มี ':'", 400, raw_send(bad_head))

    # client ส่ง frame ชนิด RESPONSE ซึ่งเป็นหน้าที่ของ server เท่านั้น
    resp = P.encode(P.Frame.response(200, req_id=1))
    record("client ส่ง RESPONSE (ผิดบทบาท)", 400, raw_send(resp))


# =========================================================================
#  กลุ่มที่ 2 - ลำดับขั้นตอนและการยืนยันตัวตน
# =========================================================================

def group_handshake() -> None:
    print(paint("\n[2] Handshake & Authentication", C.BOLD, C.CYAN))

    # ข้าม HELLO แล้วสั่ง JOIN เลย
    cli = NexusClient(HOST, PORT, quiet=True)
    cli.connect()
    record("สั่ง JOIN ก่อน HELLO", 403, cli.call("JOIN", "#general").code,
           "ต้อง HELLO ก่อนเสมอ")
    cli.close()

    # HELLO แล้วแต่ยังไม่ AUTH
    cli = fresh(user=None)
    record("สั่ง ROOMS ก่อน AUTH", 401, cli.call("ROOMS").code, "ต้อง login ก่อน")

    # HELLO ที่บอกเวอร์ชันผิด
    record("HELLO ประกาศ Proto ผิดเวอร์ชัน", 426,
           cli.call("HELLO", "*", {"Proto": "NEXUS/9.0"}).code)

    # method ที่ไม่มีในสเปก
    record("method ที่ไม่มีในสเปก (DANCE)", 405, cli.call("DANCE").code)
    cli.close()

    # ขอ challenge -> ได้ 101
    cli = fresh(user=None)
    ch = cli.call("AUTH", "*", {"User": "alice"})
    record("AUTH รอบแรก ขอ challenge", 101, ch.code,
           f"nonce={ (ch.get('Nonce') or '')[:12] }...")

    # ตอบ proof ผิด -> 401
    record("AUTH ตอบ proof ผิด", 401,
           cli.call("AUTH", "*", {"User": "alice", "Proof": "00" * 32}).code)

    # ผู้ใช้ที่ไม่มีอยู่จริง
    ch2 = cli.call("AUTH", "*", {"User": "ghost"})
    proof = P.make_proof(P.secret_of("whatever"), ch2.get("Nonce", ""), "ghost")
    record("AUTH ด้วยผู้ใช้ที่ไม่มีอยู่", 401,
           cli.call("AUTH", "*", {"User": "ghost", "Proof": proof}).code)

    # ตอบ proof โดยไม่ได้ขอ challenge ก่อน
    record("ส่ง Proof โดยไม่มี challenge", 400,
           cli.call("AUTH", "*", {"User": "alice", "Proof": "aa" * 32}).code)

    # login ถูกต้อง
    record("AUTH ถูกต้อง (HMAC-SHA256)", 200, cli.auth("alice", "alice123").code,
           "รหัสผ่านไม่เคยวิ่งบนสาย")
    cli.close()


# =========================================================================
#  กลุ่มที่ 3 - การจัดการห้องและข้อความ
# =========================================================================

def group_rooms() -> None:
    print(paint("\n[3] Rooms & Messaging", C.BOLD, C.CYAN))
    cli = fresh("alice", "alice123")

    record("ชื่อห้องผิดรูปแบบ (ไม่มี #)", 400, cli.call("JOIN", "general").code)
    record("ชื่อห้องมีอักขระต้องห้าม", 400, cli.call("JOIN", "#bad!room").code)
    record("target มีช่องว่างปน (start-line เพี้ยน)", 400,
           cli.call("JOIN", "#bad room").code, "กฎ start-line ต้องมี 3 token")
    record("SAY ก่อนเข้าห้อง", 403,
           cli.call("SAY", "#general", {}, b"hi").code)
    record("JOIN ห้องที่ถูกต้อง", 200, cli.call("JOIN", "#general").code)
    record("JOIN ห้องเดิมซ้ำ", 409, cli.call("JOIN", "#general").code)
    record("SAY ข้อความว่าง", 400, cli.call("SAY", "#general", {}, b"   ").code)
    record("SAY ข้อความยาวเกิน 4096 ไบต์", 413,
           cli.call("SAY", "#general", {}, b"x" * 5000).code)
    record("SAY ปกติ", 202,
           cli.call("SAY", "#general", {}, "สวัสดีครับ".encode()).code,
           "202 = รับไว้แล้ว กำลัง push ต่อ")
    record("WHO ห้องที่ไม่มีอยู่", 404, cli.call("WHO", "#nowhere").code)
    record("LEAVE ห้องที่ไม่ได้อยู่", 404, cli.call("LEAVE", "#project").code)
    record("LEAVE ห้องที่อยู่", 200, cli.call("LEAVE", "#general").code)
    cli.close()


# =========================================================================
#  กลุ่มที่ 4 - การรับส่งไฟล์
# =========================================================================

def group_files() -> None:
    print(paint("\n[4] File transfer (chunked + checksum + range)", C.BOLD, C.CYAN))
    cli = fresh("alice", "alice123")
    cli.call("JOIN", "#files")

    blob = os.urandom(300_000)                      # ~293 KiB -> ต้องแตกเป็น 3 chunk
    tmp = "probe_payload.bin"
    with open(tmp, "wb") as fh:
        fh.write(blob)
    digest = P.sha256_hex(blob)

    # ชื่อไฟล์อันตราย (path traversal)
    record("ชื่อไฟล์มี path traversal", 400,
           cli.call("PUT", "#files", {"Name": "../../etc/passwd",
                                      "Length": "10", "SHA256": "a" * 64}).code,
           "กัน directory traversal")

    # ไม่ส่ง Length
    record("PUT ไม่มี header Length", 400,
           cli.call("PUT", "#files", {"Name": "x.bin", "SHA256": "a" * 64}).code)

    # ไฟล์ใหญ่เกินเพดาน
    record("PUT ไฟล์เกิน MAX_FILE_SIZE", 413,
           cli.call("PUT", "#files", {"Name": "big.bin", "SHA256": "a" * 64,
                                      "Length": str(P.MAX_FILE_SIZE + 1)}).code)

    # อัปโหลดจริง
    res = cli.upload("#files", tmp, overwrite=True)
    record("PUT ไฟล์ 300 KB (3 chunks)", 201, res.code,
           f"rate={res.get('Rate-KBps')} KB/s")

    # อัปโหลดซ้ำโดยไม่บอก Overwrite
    record("PUT ไฟล์ชื่อซ้ำ (ไม่ใส่ Overwrite)", 409,
           cli.call("PUT", "#files", {"Name": tmp, "Length": "5",
                                      "SHA256": P.sha256_hex(b"hello")}).code)

    # ประกาศ checksum ผิด -> ต้องได้ 422
    req_id = cli.begin("PUT", "#files", {"Name": "corrupt.bin", "Length": "11",
                                         "SHA256": "b" * 64, "Overwrite": "yes"})
    if cli.wait(req_id).code == 100:
        cli.send(P.Frame.request("DATA", "#files", {}, b"hello world", req_id, P.F_END))
        record("PUT ข้อมูลไม่ตรง SHA256", 422, cli.wait(req_id).code,
               "ตรวจ integrity ปลายทาง")
    cli.done(req_id)

    # ประกาศ Length ไม่ตรงกับข้อมูลจริง
    req_id = cli.begin("PUT", "#files", {"Name": "shorty.bin", "Length": "100",
                                         "SHA256": P.sha256_hex(b"abc"),
                                         "Overwrite": "yes"})
    if cli.wait(req_id).code == 100:
        cli.send(P.Frame.request("DATA", "#files", {}, b"abc", req_id, P.F_END))
        record("PUT ส่งข้อมูลสั้นกว่า Length", 400, cli.wait(req_id).code)
    cli.done(req_id)

    # GET ไฟล์ที่ไม่มี
    record("GET ไฟล์ที่ไม่มีอยู่", 404,
           cli.call("GET", "#files", {"Name": "ghost.bin"}).code)

    # GET เต็มไฟล์ + ตรวจ checksum ที่ปลายทาง
    head, data = cli.download("#files", tmp)
    ok = P.sha256_hex(data) == digest and len(data) == len(blob)
    record("GET เต็มไฟล์ + ตรวจ sha256", 200, head.code,
           "ข้อมูลตรงต้นฉบับ" if ok else paint("ข้อมูลเพี้ยน!", C.RED))

    # GET แบบ Range (ดาวน์โหลดต่อจากที่ค้าง)
    offset = 200_000
    head, part = cli.download("#files", tmp, resume_from=offset)
    ok = part == blob[offset:]
    record("GET ต่อจาก byte 200000 (Range)", 206, head.code,
           f"{head.get('Content-Range')} {'ตรง' if ok else 'ไม่ตรง!'}")

    # Range เกินขนาดไฟล์
    record("GET Range เกินขนาดไฟล์", 400,
           cli.call("GET", "#files", {"Name": tmp, "Range": "bytes=999999999-"}).code)

    # If-None-Match ตรงกับของเดิม -> ไม่ต้องส่งซ้ำ
    record("GET ที่มีไฟล์อยู่แล้ว (If-None-Match)", 304,
           cli.call("GET", "#files", {"Name": tmp, "If-None-Match": digest}).code,
           "ประหยัด bandwidth")

    # ลบไฟล์ของคนอื่น
    bob = fresh("bob", "bob123")
    bob.call("JOIN", "#files")
    record("DEL ไฟล์ของผู้ใช้อื่น", 403,
           bob.call("DEL", "#files", {"Name": tmp}).code, "เจ้าของเท่านั้น")
    bob.close()

    record("DEL ไฟล์ของตัวเอง", 200, cli.call("DEL", "#files", {"Name": tmp}).code)
    record("DEL ไฟล์ที่ลบไปแล้ว", 404, cli.call("DEL", "#files", {"Name": tmp}).code)

    cli.close()
    os.remove(tmp)


# =========================================================================
#  กลุ่มที่ 5 - การป้องกันตัวของ server
# =========================================================================

def group_limits(check_capacity: bool) -> None:
    print(paint("\n[5] Server protection - rate limit / capacity", C.BOLD, C.CYAN))

    # ยิงรัว ๆ จนโดน token bucket
    cli = fresh("carol", "carol123")
    ids = [cli.begin("ROOMS") for _ in range(60)]
    codes: dict[int, int] = {}
    for rid in ids:
        try:
            code = cli.wait(rid, timeout=10).code
        except TimeoutError:
            code = 0
        codes[code] = codes.get(code, 0) + 1
        cli.done(rid)
    record("ยิง 60 requests รวดเดียว -> rate limit", 429,
           429 if codes.get(429) else max(codes, key=codes.get),
           f"สรุป {codes}")

    # หลังรอสักครู่ token เติมกลับมา ต้องใช้งานได้ปกติ
    time.sleep(1.5)
    record("รอ 1.5 วินาที แล้วยิงใหม่", 200, cli.call("ROOMS").code,
           "token bucket เติมกลับ")
    cli.close()

    if not check_capacity:
        return

    # เปิด server ชั่วคราวที่รับได้แค่ 1 คน เพื่อทดสอบ 503
    port = PORT + 500
    proc = subprocess.Popen(
        [sys.executable, "nexus_server.py", "--port", str(port),
         "--udp-port", str(port + 1), "--max-clients", "1",
         "--data-dir", "server_data_probe"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(40):                        # รอ server พร้อม
            try:
                socket.create_connection((HOST, port), 0.3).close()
                break
            except OSError:
                time.sleep(0.15)

        first = NexusClient(HOST, port, quiet=True)
        first.connect()
        first.hello()

        # ใช้ socket ดิบสำหรับรายที่สอง เพื่ออ่าน frame แรกเองโดยตรง
        # (ถ้าใช้ NexusClient reader thread จะกิน frame ไปก่อน)
        second = socket.create_connection((HOST, port), 5)
        second.settimeout(5)
        try:
            got = P.read_frame(second).code
        except Exception:
            got = 0
        second.close()
        record("client เกินโควตา (--max-clients 1)", 503, got,
               "Service Unavailable")
        first.close()
    finally:
        proc.terminate()
        proc.wait(timeout=5)


# =========================================================================
#  กลุ่มที่ 6 - multiplexing และ event push
# =========================================================================

def group_advanced() -> None:
    print(paint("\n[6] Multiplexing & server push", C.BOLD, C.CYAN))

    # ยิง 4 คำขอต่างชนิดพร้อมกันบน connection เดียว แล้วเก็บผลตาม REQ_ID
    cli = fresh("alice", "alice123")
    cli.call("JOIN", "#project")
    ids = [cli.begin("ROOMS"), cli.begin("WHO", "#project"),
           cli.begin("LIST", "#project"), cli.begin("STAT")]
    codes = []
    for rid in ids:
        codes.append(cli.wait(rid).code)
        cli.done(rid)
    record("ยิง 4 คำขอพร้อมกัน (multiplex)", True, all(c in (200, 204) for c in codes),
           f"codes={codes} จับคู่ด้วย REQ_ID ถูกทุกอัน")

    # bob พูดในห้อง -> alice ต้องได้ EVENT MESSAGE แบบ push
    bob = fresh("bob", "bob123")
    bob.call("JOIN", "#project")
    while not cli.events.empty():
        cli.events.get_nowait()
    bob.call("SAY", "#project", {}, "ทดสอบ push event".encode())

    got_event = ""
    deadline = time.time() + 3
    while time.time() < deadline:
        try:
            ev = cli.events.get(timeout=0.3)
        except Exception:
            continue
        if ev.ftype == P.T_EVENT and ev.event_name == "MESSAGE":
            got_event = f"จาก {ev.get('From')}: {ev.text()}"
            break
    record("รับ EVENT MESSAGE ที่ server push มา", True, bool(got_event), got_event)

    # ตรวจว่า payload ใหญ่ถูกบีบอัดด้วย zlib จริง
    repetitive = ("NEXUS " * 400).encode()
    raw_len = len(P.encode(P.Frame.request("SAY", "#project", {}, repetitive)))
    zip_len = len(P.encode(P.Frame.request("SAY", "#project", {}, repetitive), True))
    record("บีบอัด zlib เมื่อ payload ซ้ำเยอะ", True, zip_len < raw_len // 2,
           f"{raw_len} -> {zip_len} ไบต์")

    # PING/PONG keepalive
    P.send_frame(cli.sock, P.Frame(P.T_PING, "PING", {}, b"probe", 0), cli.send_lock)
    try:
        cli.pongs.get(timeout=3)
        record("keepalive PING -> PONG", True, True)
    except Exception:
        record("keepalive PING -> PONG", True, False)

    bob.close()
    cli.close()


# --------------------------------------------------------------------- MAIN

def main() -> int:
    global HOST, PORT
    setup()
    ap = argparse.ArgumentParser(description="ชุดทดสอบโปรโตคอล NEXUS/1.0")
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--no-capacity", action="store_true",
                    help="ข้ามการทดสอบ 503 (ไม่ต้องเปิด server ชั่วคราว)")
    args = ap.parse_args()
    HOST, PORT = args.host, args.port

    banner("NEXUS PROTOCOL PROBE", f"ทดสอบ server ที่ {HOST}:{PORT}")

    try:
        socket.create_connection((HOST, PORT), 3).close()
    except OSError as err:
        log(f"ต่อ server ไม่ได้ ({err}) - เปิด server ก่อนด้วย: "
            f"python nexus_server.py --port {PORT}", C.RED)
        return 1

    t0 = time.time()
    group_framing()
    group_handshake()
    group_rooms()
    group_files()
    group_limits(not args.no_capacity)
    group_advanced()

    passed = sum(1 for r in RESULTS if r[3])
    total = len(RESULTS)
    print()
    banner("สรุปผลการทดสอบ",
           f"ผ่าน {passed}/{total} ข้อ  ใช้เวลา {time.time() - t0:.1f} วินาที")
    for name, exp, got, ok, _ in RESULTS:
        if not ok:
            print(paint(f"  FAILED: {name}  (expect {exp}, got {got})", C.RED))

    codes_seen = sorted({r[2] for r in RESULTS if r[2].isdigit() and r[2] != "0"},
                        key=int)
    log(f"status code ที่ทดสอบครอบคลุม: {', '.join(codes_seen)}", C.CYAN)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())

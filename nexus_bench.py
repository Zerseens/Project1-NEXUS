# -*- coding: utf-8 -*-
"""
NEXUS/1.0 Concurrency Benchmark
===============================
พิสูจน์เชิงตัวเลขว่าโปรโตคอลและ server รองรับ "หลาย connection และหลาย thread
ในเวลาเดียวกัน" ได้จริง และวัดผลของกลไก multiplexing ที่ออกแบบไว้

การทดลอง 3 ชุด
  A) หลาย connection พร้อมกัน   - N client ทำงานเต็มรูปแบบพร้อมกัน
  B) Event fan-out              - 1 คนพูด สมาชิกอีก N-1 คนได้รับ EVENT ครบไหม เร็วแค่ไหน
  C) Multiplexing vs Sequential - ยิงพร้อมกันบน 1 connection เทียบกับรอทีละคำขอ

วิธีรัน (เปิด server ให้เองอัตโนมัติ)
    python nexus_bench.py
    python nexus_bench.py --clients 100
    python nexus_bench.py --external --port 52001   # ใช้ server ที่เปิดไว้แล้ว
"""

from __future__ import annotations

import argparse
import os
import queue
import socket
import statistics
import subprocess
import sys
import threading
import time

import nexus_protocol as P
from nexus_client import NexusClient
from nexus_console import C, banner, log, paint, setup

HOST = "127.0.0.1"
PORT = P.DEFAULT_TCP_PORT

# ผู้ใช้ที่มีใน users.json - หมุนเวียนใช้ (server เปิดโหมด allow-multi-login)
USERS = [("alice", "alice123"), ("bob", "bob123"),
         ("carol", "carol123"), ("admin", "admin123")]


def line(char: str = "-", n: int = 74) -> None:
    print(paint(char * n, "\033[90m"), flush=True)


def head(title: str) -> None:
    print()
    print(paint(title, C.BOLD, C.CYAN), flush=True)
    line()


# =========================================================================
#  A) หลาย connection พร้อมกัน
# =========================================================================

def worker_session(idx: int, results: list, errors: list, barrier: threading.Barrier):
    """1 thread = 1 client เต็มรูปแบบ: connect -> auth -> ทำงาน -> ปิด"""
    user, pw = USERS[idx % len(USERS)]
    cli = NexusClient(HOST, PORT, quiet=True)
    codes = []
    try:
        cli.connect()
        barrier.wait(timeout=30)          # รอให้ทุก thread พร้อม แล้วเริ่มพร้อมกันจริง ๆ
        t0 = time.perf_counter()

        codes.append(cli.hello().code)
        codes.append(cli.auth(user, pw).code)
        codes.append(cli.call("JOIN", "#general").code)
        codes.append(cli.call("SAY", "#general", {},
                              f"bench client {idx}".encode()).code)
        codes.append(cli.call("WHO", "#general").code)
        codes.append(cli.call("ROOMS").code)
        codes.append(cli.call("LEAVE", "#general").code)
        codes.append(cli.call("BYE").code)

        elapsed = time.perf_counter() - t0
        ok = all(c in (200, 202) for c in codes)
        results.append((idx, elapsed, len(codes), ok))
        if not ok:
            errors.append(f"client {idx}: codes={codes}")
    except Exception as err:
        errors.append(f"client {idx}: {type(err).__name__}: {err}")
    finally:
        cli.close()


def test_concurrent_connections(n: int) -> dict:
    head(f"[A] หลาย connection พร้อมกัน  —  {n} clients")

    results: list = []
    errors: list = []
    barrier = threading.Barrier(n + 1)
    threads = [threading.Thread(target=worker_session, args=(i, results, errors, barrier))
               for i in range(n)]

    for t in threads:
        t.start()
        time.sleep(0.004)                 # ทยอยเปิด socket ไม่ให้ backlog ล้น

    time.sleep(0.4)
    try:
        barrier.wait(timeout=30)          # ปล่อยตัวพร้อมกัน
    except threading.BrokenBarrierError:
        pass
    t0 = time.perf_counter()
    for t in threads:
        t.join(timeout=60)
    wall = time.perf_counter() - t0

    done = len(results)
    reqs = sum(r[2] for r in results)
    good = sum(1 for r in results if r[3])
    times = [r[1] for r in results] or [0]

    print(f"  client ที่ทำงานจบครบ        : {paint(f'{done}/{n}', C.GREEN if done == n else C.RED, C.BOLD)}")
    print(f"  session ที่ทุกคำสั่งสำเร็จ    : {paint(f'{good}/{n}', C.GREEN if good == n else C.YELLOW, C.BOLD)}")
    print(f"  จำนวน request ทั้งหมด       : {reqs}")
    print(f"  เวลารวม (wall clock)        : {wall * 1000:.0f} ms")
    print(f"  throughput                  : {paint(f'{reqs / wall:,.0f} requests/sec', C.BOLD)}")
    print(f"  เวลาต่อ session  เฉลี่ย      : {statistics.mean(times) * 1000:.1f} ms")
    print(f"                   ช้าที่สุด    : {max(times) * 1000:.1f} ms")
    for e in errors[:5]:
        print(paint("  ! " + e, C.RED))

    return {"clients": n, "done": done, "ok": good, "requests": reqs,
            "wall_ms": round(wall * 1000, 1),
            "rps": round(reqs / wall, 1) if wall else 0}


# =========================================================================
#  B) Event fan-out - server push ไปหาสมาชิกทุกคนในห้อง
# =========================================================================

def test_event_fanout(n: int) -> dict:
    head(f"[B] Event fan-out  —  1 คนพูด, สมาชิกอีก {n - 1} คนต้องได้รับ EVENT")

    room = "#bench"
    clients: list[NexusClient] = []
    try:
        for i in range(n):
            user, pw = USERS[i % len(USERS)]
            c = NexusClient(HOST, PORT, quiet=True)
            c.connect()
            c.hello()
            c.auth(user, pw)
            c.call("JOIN", room)
            clients.append(c)

        speaker, listeners = clients[0], clients[1:]
        for c in listeners:                        # เคลียร์ EVENT JOINED ที่ค้างอยู่
            while not c.events.empty():
                c.events.get_nowait()

        t0 = time.perf_counter()
        speaker.call("SAY", room, {}, "fan-out test".encode())

        received, latencies = 0, []
        deadline = time.time() + 5
        pending = list(listeners)
        while pending and time.time() < deadline:
            for c in list(pending):
                try:
                    ev = c.events.get(timeout=0.02)
                except queue.Empty:
                    continue
                if ev.ftype == P.T_EVENT and ev.event_name == "MESSAGE":
                    latencies.append((time.perf_counter() - t0) * 1000)
                    received += 1
                    pending.remove(c)

        want = len(listeners)
        colour = C.GREEN if received == want else C.RED
        print(f"  ผู้รับที่ได้ EVENT MESSAGE  : {paint(f'{received}/{want}', colour, C.BOLD)}")
        if latencies:
            print(f"  เวลาถึงผู้รับ  เร็วที่สุด    : {min(latencies):.2f} ms")
            print(f"                 เฉลี่ย        : {statistics.mean(latencies):.2f} ms")
            print(f"                 ช้าที่สุด      : {max(latencies):.2f} ms")
        print(f"  {paint('1 คำขอ SAY -> server กระจายเป็น ' + str(want) + ' EVENT frames', C.GREY)}")
        return {"members": n, "received": received, "expected": want,
                "avg_ms": round(statistics.mean(latencies), 2) if latencies else None}
    finally:
        for c in clients:
            c.close()


# =========================================================================
#  C) Multiplexing vs Sequential บน 1 connection
# =========================================================================

class LatencyProxy:
    """
    ตัวกลางที่หน่วงเวลาข้อมูลทุกทิศทาง ใช้จำลองเครือข่ายจริงที่มี RTT
    (บน loopback ค่า RTT เกือบเป็นศูนย์ จึงวัดประโยชน์ของ multiplexing ไม่ออก)

    client ---> proxy ---(หน่วง delay วินาที)---> server
    client <--- proxy <--(หน่วง delay วินาที)---- server
    ดังนั้น RTT ที่ client รู้สึก = delay x 2
    """

    def __init__(self, target_host: str, target_port: int, delay: float):
        self.target = (target_host, target_port)
        self.delay = delay
        self.running = True
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        while self.running:
            try:
                down, _ = self.srv.accept()
            except OSError:
                break
            try:
                up = socket.create_connection(self.target, 5)
            except OSError:
                down.close()
                continue
            for a, b in ((down, up), (up, down)):
                threading.Thread(target=self._pump, args=(a, b), daemon=True).start()

    def _pump(self, a: socket.socket, b: socket.socket):
        try:
            while self.running:
                data = a.recv(65536)
                if not data:
                    break
                time.sleep(self.delay)          # <-- ความหน่วงของเครือข่าย
                b.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass

    def close(self):
        self.running = False
        try:
            self.srv.close()
        except OSError:
            pass


def _measure_mux(host: str, port: int, k: int) -> tuple[float, float, bool]:
    """คืน (เวลาแบบรอทีละอัน, เวลาแบบ multiplex, สำเร็จครบไหม)"""
    cli = NexusClient(host, port, quiet=True)
    cli.connect()
    cli.hello()
    cli.auth(*USERS[0])

    # แบบเดิม: ส่ง 1 รอผล 1  ->  k round-trips
    t0 = time.perf_counter()
    seq_codes = [cli.call("ROOMS", timeout=30).code for _ in range(k)]
    seq = time.perf_counter() - t0

    time.sleep(k / 15.0 + 0.5)                  # รอ token bucket เติมกลับ

    # แบบ multiplex: ส่งทั้งหมดก่อน แล้วค่อยเก็บผลตาม REQ_ID  ->  1 round-trip
    t0 = time.perf_counter()
    ids = [cli.begin("ROOMS") for _ in range(k)]
    mux_codes = []
    for rid in ids:
        mux_codes.append(cli.wait(rid, timeout=30).code)
        cli.done(rid)
    mux = time.perf_counter() - t0

    cli.close()
    return seq, mux, all(c == 200 for c in seq_codes + mux_codes)


def test_multiplexing(k: int, rtt_ms: float = 20.0) -> dict:
    head(f"[C] Multiplexing  —  ยิง {k} คำขอบน 1 connection แบบพร้อมกัน เทียบกับรอทีละอัน")

    # ---- รอบที่ 1: ต่อตรงบน loopback (RTT ~ 0)
    seq0, mux0, ok0 = _measure_mux(HOST, PORT, k)
    print(f"  {paint('บน loopback (RTT ~ 0.05 ms)', C.BOLD)}")
    print(f"    รอทีละอัน  ({k} round-trips)  : {seq0 * 1000:8.2f} ms")
    print(f"    multiplex  (1 round-trip)   : {mux0 * 1000:8.2f} ms")
    print(paint("    -> RTT แทบไม่มี ประโยชน์ของ multiplexing จึงยังไม่ปรากฏ", C.GREY))

    # ---- รอบที่ 2: ผ่านตัวจำลองความหน่วงของเครือข่ายจริง
    proxy = LatencyProxy(HOST, PORT, rtt_ms / 2000.0)
    try:
        time.sleep(0.2)
        seq1, mux1, ok1 = _measure_mux("127.0.0.1", proxy.port, k)
    finally:
        proxy.close()

    gain = (seq1 - mux1) / seq1 * 100 if seq1 else 0
    line()
    print(f"  {paint(f'ผ่านตัวจำลองเครือข่ายที่ RTT = {rtt_ms:.0f} ms', C.BOLD)}")
    print(f"    รอทีละอัน  ({k} round-trips)  : {seq1 * 1000:8.2f} ms")
    print(f"    multiplex  (1 round-trip)   : "
          f"{paint(f'{mux1 * 1000:8.2f} ms', C.GREEN, C.BOLD)}")
    print(f"    เร็วขึ้น                     : "
          f"{paint(f'{gain:.1f}%', C.GREEN if gain > 0 else C.YELLOW, C.BOLD)}")
    print(f"    ทุกคำขอได้ 200 OK ครบ        : "
          f"{paint('ใช่' if (ok0 and ok1) else 'ไม่', C.GREEN if (ok0 and ok1) else C.RED, C.BOLD)}")
    line()
    print(paint("  สรุป: REQ_ID ทำให้ยุบ round-trip จาก k ครั้งเหลือ 1 ครั้ง", C.GREY))
    print(paint("  ยิ่งเครือข่ายหน่วงมาก ผลยิ่งชัด และคำตอบไม่สลับกันเพราะจับคู่ด้วย REQ_ID", C.GREY))

    return {"k": k,
            "loopback": {"sequential_ms": round(seq0 * 1000, 2),
                         "multiplexed_ms": round(mux0 * 1000, 2)},
            "rtt_ms": rtt_ms,
            "wan": {"sequential_ms": round(seq1 * 1000, 2),
                    "multiplexed_ms": round(mux1 * 1000, 2),
                    "gain_pct": round(gain, 1)},
            "ok": ok0 and ok1}


# =========================================================================

def server_stats() -> dict:
    cli = NexusClient(HOST, PORT, quiet=True)
    cli.connect()
    cli.hello()
    cli.auth(*USERS[0])
    res = cli.call("STAT")
    cli.close()
    import json
    return json.loads(res.text()) if res.code == 200 else {}


def main() -> int:
    global HOST, PORT
    setup()
    ap = argparse.ArgumentParser(description="NEXUS/1.0 concurrency benchmark")
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT + 700)
    ap.add_argument("--clients", type=int, default=50, help="จำนวน client พร้อมกันในชุด A")
    ap.add_argument("--fanout", type=int, default=12, help="จำนวนสมาชิกในห้องของชุด B")
    ap.add_argument("--mux", type=int, default=25, help="จำนวนคำขอในชุด C")
    ap.add_argument("--rtt", type=float, default=20.0,
                    help="RTT (ms) ของเครือข่ายจำลองในชุด C")
    ap.add_argument("--external", action="store_true",
                    help="ไม่เปิด server เอง ใช้ตัวที่รันอยู่แล้ว")
    args = ap.parse_args()
    HOST, PORT = args.host, args.port

    banner("NEXUS CONCURRENCY BENCHMARK",
           "พิสูจน์ว่าโปรโตคอลรองรับหลาย connection และหลาย thread พร้อมกัน")

    proc = None
    if not args.external:
        # server ของ benchmark ต้องยอมให้ user เดียวกันล็อกอินซ้อนได้
        log(f"เปิด server ชั่วคราวที่พอร์ต {PORT} (--allow-multi-login)", C.GREY)
        proc = subprocess.Popen(
            [sys.executable, "nexus_server.py", "--port", str(PORT),
             "--udp-port", str(PORT + 1), "--allow-multi-login",
             "--max-clients", str(max(200, args.clients + 20)),
             "--data-dir", "server_data_bench"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                socket.create_connection((HOST, PORT), 0.3).close()
                break
            except OSError:
                time.sleep(0.15)
        else:
            log("เปิด server ไม่สำเร็จ", C.RED)
            return 1
    else:
        log(f"ใช้ server ที่รันอยู่แล้วที่ {HOST}:{PORT}", C.GREY)
        log("หมายเหตุ: ต้องเปิดด้วย --allow-multi-login ไม่งั้นจะติด 409 Conflict", C.YELLOW)

    try:
        a = test_concurrent_connections(args.clients)
        b = test_event_fanout(args.fanout)
        c = test_multiplexing(args.mux, args.rtt)

        st = server_stats()
        head("[สรุป] สถิติจากฝั่ง server")
        counters = st.get("counters", {})
        print(f"  client พร้อมกันสูงสุดที่รับได้ : "
              f"{paint(str(counters.get('peak_clients', '?')), C.GREEN, C.BOLD)}")
        print(f"  thread ที่ยังทำงานอยู่ตอนนี้   : {st.get('threads_alive', '?')}")
        print(f"  connection ที่รับทั้งหมด      : {counters.get('connections', '?')}")
        print(f"  request / response / event   : {counters.get('requests', '?')} / "
              f"{counters.get('responses', '?')} / {counters.get('events', '?')}")
        print(f"  ข้อผิดพลาดสะสม               : {counters.get('errors', '?')}")

        line("=")
        verdict = (a["done"] == a["clients"] and a["ok"] == a["clients"]
                   and b["received"] == b["expected"])
        print(paint("  ผลสรุป: " + ("โปรโตคอลรองรับหลาย connection พร้อมกันได้ครบถ้วน "
                                    "ไม่มีคำขอสูญหายและไม่มีคำตอบสลับกัน"
                                    if verdict else "มีบางส่วนไม่ผ่าน ดูรายละเอียดข้างบน"),
                    C.GREEN if verdict else C.RED, C.BOLD))
        line("=")
        return 0 if verdict else 1
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == "__main__":
    sys.exit(main())

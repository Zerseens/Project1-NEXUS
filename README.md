# NEXUS/1.0 — Networked EXchange and Update Service

**Project 1: Socket Programming**
Kantinant Jongpakpaisal · 6710405265 · 01418351 หมู่ 1

โปรโตคอลชั้น Application ที่ออกแบบขึ้นใหม่ทั้งหมดบน Socket API ของ Python
ไม่ได้ดัดแปลงจาก HTTP, WebSocket หรือ FTP และไม่ใช้ไลบรารีสำเร็จรูปใด ๆ

| ส่งอะไรบ้าง | ไฟล์ |
|---|---|
| รายงาน | [`รายงาน.pdf`](รายงาน.pdf) |
| สไลด์ | [`Presentation_Slide.pdf`](Presentation_Slide.pdf) |
| คลิปนำเสนอ | https://www.youtube.com/watch?v=XLp8ALWmIMI |
| Source code | ไฟล์ `.py` และ `.lua` ใน repository นี้ |

---

## วิธีรัน

ใช้ Python 3 ล้วน ไม่ต้องติดตั้งอะไรเพิ่ม

```bash
# หน้าต่าง 1 — server (TCP 52001 + UDP discovery 52002)
python nexus_server.py --trace --allow-multi-login

# หน้าต่าง 2 — แอปหน้าจอกราฟิก
python nexus_app.py --user alice --password alice123

# หน้าต่าง 3 — client บรรทัดคำสั่ง (เห็น hexdump ของไบต์จริง)
python nexus_client.py --trace --user bob --password bob123
```

ผู้ใช้ทดสอบ: `alice/alice123` · `bob/bob123` · `carol/carol123` · `admin/admin123`

## ชุดทดสอบ

```bash
python test_protocol.py     # unit test ชั้น framing 18 ข้อ (ไม่ต้องเปิด server)
python nexus_probe.py       # ทดสอบโปรโตคอล 50 ข้อ (ต้องมี server รันอยู่)
python nexus_bench.py       # วัด concurrency, event fan-out, multiplexing
```

## ไฟล์ในโปรเจกต์

| ไฟล์ | หน้าที่ |
|---|---|
| `nexus_protocol.py` | **ตัวโปรโตคอล** — frame format หัวคงที่ 15 ไบต์, encode/decode, ตาราง status code, HMAC |
| `nexus_server.py` | TCP server (1 thread ต่อ 1 client) + UDP discovery + keepalive + token bucket |
| `nexus_client.py` | **ไลบรารีฝั่ง client** (reader thread + multiplexing) + หน้าจอบรรทัดคำสั่ง |
| `nexus_app.py` | **แอปหน้าจอกราฟิก** บนไลบรารีตัวเดียวกัน พร้อม Protocol Inspector ที่แสดงทุก frame แบบเรียลไทม์ |
| `nexus_probe.py` | ชุดทดสอบโปรโตคอลอัตโนมัติ 50 ข้อ |
| `nexus_bench.py` | วัดการรองรับหลาย connection, event fan-out และ multiplexing |
| `test_protocol.py` | unit test ของชั้น framing 18 ข้อ |
| `nexus.lua` | **Wireshark dissector** ของโปรโตคอลนี้ (TCP + UDP) |
| `nexus_console.py` | ตัวช่วยแสดงผลสีบนหน้าจอ |

## จุดเด่นของโปรโตคอล

- **หัว frame ไบนารีขนาดคงที่ 15 ไบต์** แก้ปัญหา TCP เป็น byte-stream ที่ไม่มีขอบเขต message
- **REQ_ID 4 ไบต์ในทุก frame** ทำให้ยิงหลายคำขอพร้อมกันบน connection เดียวได้ (multiplexing)
- **EVENT frame ที่ใช้ REQ_ID = 0** สำหรับ server push โดยไม่ต้อง polling
- **flag MORE / END** สำหรับสตรีมข้อมูลใหญ่แบบแบ่ง chunk
- **บังคับตรวจ SHA-256 ที่ปลายทาง** ไม่ตรงตอบ `422 Checksum Mismatch`
- **ยืนยันตัวตนแบบ challenge–response** ด้วย HMAC-SHA256 รหัสผ่านไม่วิ่งบนสาย
- **UDP broadcast discovery** สำหรับหา server ใน LAN ซึ่งเป็นงานที่ TCP ทำไม่ได้
- **header block เป็นข้อความ UTF-8 อ่านออกด้วยตา** ต่างจาก HTTP/2 ที่บีบด้วย HPACK

การเพิ่มแอปหน้าจอกราฟิก (`nexus_app.py`) เข้ามาทั้งตัว แก้ `nexus_protocol.py`
และ `nexus_server.py` รวมกัน **0 บรรทัด** — client ทั้งสองตัวคุยข้ามกันได้
และ server แยกไม่ออกว่าฝั่งไหนเป็นหน้าจอ ฝั่งไหนเป็นบรรทัดคำสั่ง

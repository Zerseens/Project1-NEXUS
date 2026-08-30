# -*- coding: utf-8 -*-
"""
Unit test ของชั้น framing (ไม่ต้องเปิด server ก็รันได้)
    python -m unittest test_protocol -v
หรือ
    python test_protocol.py
"""

import io
import unittest

import nexus_protocol as P


class FakeSocket:
    """socket ปลอมที่คืนข้อมูลทีละนิด เพื่อพิสูจน์ว่า recv_exact ทำงานถูก"""

    def __init__(self, data: bytes, drip: int = 3):
        self.buf = io.BytesIO(data)
        self.drip = drip

    def recv(self, n: int) -> bytes:
        return self.buf.read(min(n, self.drip))


class TestFraming(unittest.TestCase):

    def test_header_is_15_bytes(self):
        self.assertEqual(P.FRAME_HEADER_SIZE, 15)

    def test_round_trip_request(self):
        original = P.Frame.request("JOIN", "#general",
                                   {"X-Test": "1", "User": "alice"},
                                   "สวัสดี".encode("utf-8"), req_id=42)
        wire = P.encode(original)
        got = P.read_frame(FakeSocket(wire))

        self.assertEqual(got.ftype, P.T_REQUEST)
        self.assertEqual(got.method, "JOIN")
        self.assertEqual(got.target, "#general")
        self.assertEqual(got.req_id, 42)
        self.assertEqual(got.get("x-test"), "1")       # header ไม่สนตัวพิมพ์
        self.assertEqual(got.text(), "สวัสดี")

    def test_round_trip_response(self):
        wire = P.encode(P.Frame.response(206, {"Content-Range": "bytes 0-9/10"},
                                         b"0123456789", req_id=7))
        got = P.read_frame(FakeSocket(wire))
        self.assertEqual(got.code, 206)
        self.assertEqual(got.phrase, "Partial Content")
        self.assertEqual(P.status_class(got.code), "Success")
        self.assertEqual(got.payload, b"0123456789")

    def test_two_frames_in_one_stream(self):
        """พิสูจน์ว่า framing แยก message ออกจากกันได้จริงบน byte-stream เดียว"""
        wire = (P.encode(P.Frame.request("PING", "*", req_id=1))
                + P.encode(P.Frame.request("STAT", "*", req_id=2)))
        sock = FakeSocket(wire, drip=5)
        self.assertEqual(P.read_frame(sock).req_id, 1)
        self.assertEqual(P.read_frame(sock).req_id, 2)

    def test_compression_round_trip(self):
        body = ("NEXUS " * 500).encode()
        wire = P.encode(P.Frame.request("SAY", "#general", {}, body, req_id=3), True)
        self.assertLess(len(wire), len(body) // 2)       # ต้องเล็กลงจริง
        got = P.read_frame(FakeSocket(wire, drip=64))
        self.assertEqual(got.payload, body)              # ได้ข้อมูลเดิมกลับมาครบ

    def test_flags(self):
        f = P.Frame.response(200, flags=P.F_MORE)
        self.assertEqual(f.flag_str(), "MORE")
        self.assertTrue(f.flags & P.F_MORE)


class TestValidation(unittest.TestCase):

    def _err(self, wire: bytes) -> P.NexusError:
        with self.assertRaises(P.NexusError) as ctx:
            P.read_frame(FakeSocket(wire))
        return ctx.exception

    def test_bad_magic(self):
        wire = P.encode(P.Frame.request("HELLO"))
        err = self._err(b"ZZ" + wire[2:])
        self.assertEqual(err.code, 400)
        self.assertTrue(err.fatal)

    def test_bad_version(self):
        wire = bytearray(P.encode(P.Frame.request("HELLO")))
        wire[2] = 99
        self.assertEqual(self._err(bytes(wire)).code, 426)

    def test_payload_too_large(self):
        wire = P.FRAME_HEADER.pack(P.MAGIC, 1, P.T_REQUEST, 0, 5, 0, P.MAX_PAYLOAD + 1)
        err = self._err(wire)
        self.assertEqual(err.code, 413)
        self.assertEqual(err.req_id, 5)                  # ต้องจำ req_id ไว้ตอบกลับได้

    def test_malformed_start_line_is_recoverable(self):
        head = b"JOIN #bad room NEXUS/1.0\r\n\r\n"
        wire = P.FRAME_HEADER.pack(P.MAGIC, 1, P.T_REQUEST, 0, 9, len(head), 0) + head
        err = self._err(wire)
        self.assertEqual(err.code, 400)
        self.assertFalse(err.fatal)                      # อ่าน frame ครบแล้ว ไปต่อได้
        self.assertEqual(err.req_id, 9)

    def test_header_without_colon(self):
        head = b"HELLO * NEXUS/1.0\r\nNoColonHere\r\n\r\n"
        wire = P.FRAME_HEADER.pack(P.MAGIC, 1, P.T_REQUEST, 0, 1, len(head), 0) + head
        self.assertEqual(self._err(wire).code, 400)

    def test_truncated_stream(self):
        wire = P.encode(P.Frame.request("HELLO"))
        with self.assertRaises(P.ConnectionClosed):
            P.read_frame(FakeSocket(wire[:8]))


class TestAuth(unittest.TestCase):

    def test_challenge_response(self):
        secret = P.secret_of("alice123")
        nonce = "a1b2c3d4"
        proof = P.make_proof(secret, nonce, "alice")
        self.assertTrue(P.verify_proof(secret, nonce, "alice", proof))

    def test_wrong_password_fails(self):
        nonce = "a1b2c3d4"
        proof = P.make_proof(P.secret_of("wrong"), nonce, "alice")
        self.assertFalse(P.verify_proof(P.secret_of("alice123"), nonce, "alice", proof))

    def test_proof_is_bound_to_nonce(self):
        """proof ของ nonce เก่าใช้ซ้ำกับ nonce ใหม่ไม่ได้ (กัน replay attack)"""
        secret = P.secret_of("alice123")
        proof_old = P.make_proof(secret, "nonce-เก่า", "alice")
        self.assertFalse(P.verify_proof(secret, "nonce-ใหม่", "alice", proof_old))

    def test_proof_is_bound_to_user(self):
        secret = P.secret_of("alice123")
        proof = P.make_proof(secret, "n1", "alice")
        self.assertFalse(P.verify_proof(secret, "n1", "bob", proof))


class TestStatusTable(unittest.TestCase):

    def test_every_class_present(self):
        for want in (1, 2, 3, 4, 5):
            self.assertTrue(any(c // 100 == want for c in P.STATUS_PHRASES),
                            f"ไม่มี status code คลาส {want}xx")

    def test_phrases(self):
        self.assertEqual(P.phrase(422), "Checksum Mismatch")
        self.assertEqual(P.phrase(999), "Unknown")
        self.assertEqual(P.status_class(429), "Client Error")


if __name__ == "__main__":
    unittest.main(verbosity=2)

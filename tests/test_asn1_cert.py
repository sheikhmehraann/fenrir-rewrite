import hashlib
import unittest
from pathlib import Path

from fenrir.container.asn1 import decode_bit_string, decode_der, encode_bit_string, encode_der_length
from fenrir.container.certificate import Certificate
from fenrir.patcher.bypass import build_bypass_cert2_override, build_bypass_cert2_wrap


class TestAsn1AndCertificate(unittest.TestCase):
    def test_der_length_short_and_long(self) -> None:
        self.assertEqual(encode_der_length(0), b"\x00")
        self.assertEqual(encode_der_length(127), b"\x7f")
        self.assertEqual(encode_der_length(128), b"\x81\x80")
        self.assertEqual(encode_der_length(0x1234), b"\x82\x12\x34")

    def test_bit_string_roundtrip(self) -> None:
        digest = hashlib.sha256(b"fenrir").digest()
        encoded = encode_bit_string(digest)
        node, end = decode_der(encoded)
        self.assertEqual(end, len(encoded))
        self.assertEqual(decode_bit_string(node), digest)

    def test_synthetic_cert2_override_and_wrap(self) -> None:
        # Build a minimal valid cert2-shaped DER SEQUENCE containing 15 items
        # (OID at index 9, BIT STRING at index 10, OID at index 13, BIT STRING at index 14)
        oid_img = bytes.fromhex("060760867693160201")
        oid_hdr = bytes.fromhex("060760867693160204")
        img_hash = hashlib.sha256(b"image").digest()
        hdr_hash = hashlib.sha256(b"header").digest()
        dummy_item = b"\x02\x01\x00"

        inner_items = [dummy_item] * 15
        inner_items[9] = oid_img
        inner_items[10] = encode_bit_string(img_hash)
        inner_items[13] = oid_hdr
        inner_items[14] = encode_bit_string(hdr_hash)

        inner_body = b"".join(inner_items)
        inner_seq = b"\x30" + encode_der_length(len(inner_body)) + inner_body
        cert2_raw = b"\x30" + encode_der_length(len(inner_seq)) + inner_seq

        cert = Certificate.from_bytes(cert2_raw)
        self.assertTrue(cert.matches(hdr_hash, img_hash))

        new_hdr = hashlib.sha256(b"new_header").digest()
        new_img = hashlib.sha256(b"new_image").digest()

        wrapped = build_bypass_cert2_wrap(cert2_raw, new_hdr, new_img)
        first_node, off = decode_der(wrapped)
        self.assertEqual(decode_bit_string(first_node), cert2_raw)
        forged_cert = Certificate.from_bytes(wrapped[off:])
        self.assertTrue(forged_cert.matches(new_hdr, new_img))

        overridden = build_bypass_cert2_override(cert2_raw, new_hdr, new_img)
        ov_node, ov_end = decode_der(overridden)
        self.assertEqual(ov_node.tag, 0xA0)
        self.assertEqual(overridden[ov_end:], cert2_raw)
        self.assertIn(new_hdr, overridden[:ov_end])
        self.assertIn(new_img, overridden[:ov_end])


if __name__ == "__main__":
    unittest.main()

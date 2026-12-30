import unittest

from fenrir.avb.vbmeta import AVB_MAGIC, inspect_vbmeta
from fenrir.devices import ARMV7_PATCHES, DEVICES, get_device
from fenrir.patcher import MatchMode, PatternMatcher, encode_arm_bl, encode_b, encode_bl, encode_thumb_bl


class TestPatcherAndDevices(unittest.TestCase):
    def test_branch_encoders(self) -> None:
        # AArch64 BL +0x100: offset=0x40 -> 0x94000040
        self.assertEqual(encode_bl(0x1000, 0x1100), bytes.fromhex("40000094"))
        # AArch64 B -0x10: offset=-4 -> 0x17FFFFFC
        self.assertEqual(encode_b(0x1010, 0x1000), bytes.fromhex("fcffff17"))
        # ARM32 BL +0x10: offset=(0x10 - 8)/4 = 2 -> 0xEB000002
        self.assertEqual(encode_arm_bl(0x1000, 0x1010), bytes.fromhex("020000eb"))
        # Thumb-2 BL produces 4 bytes
        self.assertEqual(len(encode_thumb_bl(0x1000, 0x1100)), 4)

    def test_pattern_matcher(self) -> None:
        buf = bytearray(b"\x01\x02\x03\x04\x01\x02\x03\x04")
        offsets = PatternMatcher.find_all(bytes(buf), b"\x01\x02\x03\x04")
        self.assertEqual(offsets, [0, 4])
        self.assertEqual(PatternMatcher.select_offsets(offsets, MatchMode.FIRST), [0])
        self.assertEqual(PatternMatcher.select_offsets(offsets, MatchMode.ALL), [0, 4])
        PatternMatcher.apply_patch_at(buf, 4, b"\x01\x02\x03\x04", b"\xaa\xbb\xcc\xdd")
        self.assertEqual(bytes(buf), b"\x01\x02\x03\x04\xaa\xbb\xcc\xdd")

    def test_device_registry(self) -> None:
        self.assertEqual(len(DEVICES), 15)
        self.assertEqual(get_device("pacman").name, "Pacman")
        self.assertEqual(get_device("x6871").name, "X6871")
        self.assertEqual(len(ARMV7_PATCHES), 7)

    def test_vbmeta_magic_constant(self) -> None:
        self.assertEqual(AVB_MAGIC, b"AVB0")


if __name__ == "__main__":
    unittest.main()

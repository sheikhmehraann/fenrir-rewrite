import unittest

from fenrir.container import ImageHeader, ImageType, LkImage, LkPartition, Magic


class TestContainer(unittest.TestCase):
    def test_synthetic_v2_image_roundtrip(self) -> None:
        lk_data = b"\x1f\x20\x03\xd5" * 16
        part = LkPartition.create(
            name="lk",
            data=lk_data,
            memory_address=0xFFFF000050F00000,
            mode=0xFFFFFFFF,
            use_extended=True,
            alignment=16,
        )
        img = LkImage(bytes(part))
        self.assertEqual(len(img), 1)
        self.assertIn("lk", img.partitions)
        parsed = img.partitions["lk"]
        self.assertEqual(parsed.data, lk_data)
        self.assertEqual(parsed.header.magic, Magic.MAGIC)
        self.assertTrue(parsed.header.is_extended)
        self.assertEqual(parsed.lk_address, 0xFFFF000050F00000)

    def test_add_and_remove_partition(self) -> None:
        p1 = LkPartition.create("lk", b"\x00" * 32, use_extended=True, alignment=8)
        img = LkImage(bytes(p1))
        img.add_partition("bl2_ext", b"\xaa" * 16, use_extended=True, alignment=8)
        self.assertEqual(img.version, 2)
        self.assertEqual(list(img.partitions.keys()), ["lk", "bl2_ext"])
        img.remove_partition("bl2_ext")
        self.assertEqual(img.version, 1)
        self.assertEqual(list(img.partitions.keys()), ["lk"])


if __name__ == "__main__":
    unittest.main()

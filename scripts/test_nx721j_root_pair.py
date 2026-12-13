import io
import hashlib
import struct
import unittest
import zlib
from nx721j_root_pair import BLOCK, Pair, APFS


def image(tag, count):
    data = bytearray([tag]) * (count * BLOCK)
    struct.pack_into("<4sIQ", data, 32, b"NXSB", BLOCK, count)
    return io.BytesIO(data)


class TestPair(unittest.TestCase):
    def setUp(self):
        self.a, self.b = image(1, 254), image(2, 17)
        self.disk = Pair(self.a, self.b)

    def test_headers(self):
        d = self.disk
        self.assertEqual(d.read(0, 1)[510:512], b"\x55\xaa")
        last = d.blocks - 1
        for current, peer, table in [(1, last, 2), (last, 1, last-4)]:
            header = bytearray(d.read(current, 1)[:92])
            self.assertEqual(header[:8], b"EFI PART")
            self.assertEqual(struct.unpack_from("<QQ", header, 24), (current, peer))
            crc, = struct.unpack_from("<I", header, 16)
            header[16:20] = bytes(4)
            self.assertEqual(crc, zlib.crc32(header))
            self.assertEqual(struct.unpack_from("<Q", header, 72)[0], table)
            entries = d.read(table, 4)
            self.assertEqual(zlib.crc32(entries), struct.unpack_from("<I", header, 88)[0])
            self.assertEqual(entries, d.read(2, 4))
            for i, (name, start, end, _) in enumerate(d.extents):
                kind, _, a, b, attr, label = struct.unpack_from("<16s16sQQQ72s", entries, i*128)
                self.assertEqual((kind, a, b, attr), (APFS.bytes_le, start, end-1, 1<<60))
                self.assertEqual(label.decode("utf-16-le").rstrip("\0"), name)

    def test_boundaries(self):
        d = self.disk
        self.assertEqual(d.read(509, 5), self.a.getvalue()[-BLOCK:] + bytes(2*BLOCK) + self.b.getvalue()[:2*BLOCK])
        self.assertEqual(d.read(528, 2), self.b.getvalue()[-BLOCK:] + d.read(2, 1))
        self.assertEqual(d.verify()["OS"]["sha256"], hashlib.sha256(self.a.getvalue()).hexdigest())

    def test_reject(self):
        for i, n in ((-1,1),(0,0),(1,17),(self.disk.blocks-1,2)):
            with self.assertRaises(ValueError):
                self.disk.read(i,n)
        for invalid in [self.a, io.BytesIO(bytes(BLOCK)),io.BytesIO(self.b.getvalue()[:-1])]:
            with self.assertRaises(ValueError):
                Pair(self.a,invalid)
        self.b.truncate(0)
        with self.assertRaises(OSError):
            self.disk.read(512,1)


if __name__ == "__main__":
    unittest.main()

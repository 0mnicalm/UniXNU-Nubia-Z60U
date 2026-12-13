"""Construct a read-only 4 KiB GPT view for two distinct, unmodified APFS images.

This is host-side layout validation only. It neither mounts nor authenticates roots.
"""
import hashlib
import os
import struct
import uuid
import zlib

BLOCK = 4096
ALIGN = 256
APFS = uuid.UUID("7c3457ef-0000-11aa-aa11-00306543ecac")
ZERO = bytes(BLOCK)


def container(image):
    image.seek(0, os.SEEK_END)
    size = image.tell()
    image.seek(0)
    head = image.read(BLOCK)
    if len(head) != BLOCK or head[32:36] != b"NXSB":
        raise ValueError("expected a raw APFS container, not a compressed DMG")
    block, count = struct.unpack_from("<IQ", head, 36)
    identity = uuid.UUID(bytes=head[72:88])
    if block != BLOCK or count * block != size or not identity.int:
        raise ValueError("invalid container geometry or UUID")
    return count, identity


class Pair:
    """The caller keeps both binary streams open for the lifetime of the view."""
    def __init__(self, os_image, system_image):
        self.extents = []
        entries = bytearray(128 * 128)
        start = ALIGN
        ids = []
        for i, (name, image) in enumerate((("OS", os_image), ("SystemOS", system_image))):
            count, identity = container(image)
            if identity in ids:
                raise ValueError("duplicate APFS container UUID")
            ids.append(identity)
            end = start + count
            if end + 5 > 0xffffffff:
                raise ValueError("disk exceeds NXQ3 block count")
            part = uuid.uuid5(identity, "NX721J " + name)
            struct.pack_into("<16s16sQQQ72s", entries, i * 128, APFS.bytes_le, part.bytes_le,
                             start, end - 1, 1 << 60, name.encode("utf-16-le"))
            self.extents.append((name, start, end, image))
            start = (end + ALIGN - 1) // ALIGN * ALIGN
        self.blocks = end + 5
        last = self.blocks - 1
        disk = uuid.uuid5(ids[0], "NX721J " + str(ids[1]))
        def header(current, peer, table):
            buf = bytearray(BLOCK)
            struct.pack_into("<8sIIIIQQQQ16sQIII", buf, 0, b"EFI PART", 0x10000, 92, 0, 0,
                             current, peer, 6, end - 1, disk.bytes_le, table, 128, 128, zlib.crc32(entries))
            struct.pack_into("<I", buf, 16, zlib.crc32(buf[:92]))
            return bytes(buf)
        mbr = bytearray(BLOCK)
        struct.pack_into("<8sII", mbr, 446, bytes.fromhex("00000200eeffffff"), 1, last)
        mbr[510:512] = b"\x55\xaa"
        self.metadata = {0: bytes(mbr), 1: header(1, last, 2), last: header(last, 1, end)}
        for i in range(4):
            self.metadata[2+i] = self.metadata[end+i] = bytes(entries[i*BLOCK:(i+1)*BLOCK])

    def read(self, index, count):
        if index < 0 or not 1 <= count <= 16 or index + count > self.blocks:
            raise ValueError("read outside NXQ3 bounds")
        result = bytearray(count * BLOCK)
        stop = index + count
        for i in range(index, stop):
            if i in self.metadata:
                result[(i-index)*BLOCK:(i-index+1)*BLOCK] = self.metadata[i]
        for _, begin, end, image in self.extents:
            a, b = max(begin, index), min(end, stop)
            if a >= b:
                continue
            image.seek((a-begin)*BLOCK)
            data = image.read((b-a)*BLOCK)
            if len(data) != (b-a)*BLOCK:
                raise OSError("short APFS image read")
            result[(a-index)*BLOCK:(b-index)*BLOCK] = data
        return bytes(result)

    def verify(self):
        report = {}
        for name, begin, end, image in self.extents:
            digest = hashlib.sha256()
            for i in range(begin, end, 16):
                digest.update(self.read(i, min(16, end-i)))
            image.seek(0)
            if digest.digest() != hashlib.file_digest(image, "sha256").digest():
                raise OSError("GPT view content mismatch")
            report[name] = dict(start=begin, end_exclusive=end, sha256=digest.hexdigest())
        return report

import struct


def encode_bl(from_addr: int, to_addr: int) -> bytes:
    offset = (to_addr - from_addr) >> 2
    if offset < -0x2000000 or offset > 0x1FFFFFF:
        raise ValueError(
            f"AArch64 BL target out of +/-128 MiB range: 0x{from_addr:x} -> 0x{to_addr:x}"
        )
    insn = 0x94000000 | (offset & 0x03FFFFFF)
    return struct.pack("<I", insn)


def encode_b(from_addr: int, to_addr: int) -> bytes:
    offset = (to_addr - from_addr) >> 2
    if offset < -0x2000000 or offset > 0x1FFFFFF:
        raise ValueError(
            f"AArch64 B target out of +/-128 MiB range: 0x{from_addr:x} -> 0x{to_addr:x}"
        )
    insn = 0x14000000 | (offset & 0x03FFFFFF)
    return struct.pack("<I", insn)


def encode_arm_bl(from_addr: int, to_addr: int) -> bytes:
    offset = (to_addr - (from_addr + 8)) >> 2
    if offset < -0x800000 or offset > 0x7FFFFF:
        raise ValueError(
            f"ARM BL target out of +/-32 MiB range: 0x{from_addr:x} -> 0x{to_addr:x}"
        )
    insn = 0xEB000000 | (offset & 0x00FFFFFF)
    return struct.pack("<I", insn)


def encode_thumb_bl(from_addr: int, to_addr: int) -> bytes:
    delta = to_addr - (from_addr + 4)
    if delta < -0x1000000 or delta > 0xFFFFFE:
        raise ValueError(
            f"Thumb-2 BL target out of +/-16 MiB range: 0x{from_addr:x} -> 0x{to_addr:x}"
        )
    s = (delta >> 24) & 1
    i1 = (delta >> 23) & 1
    i2 = (delta >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (delta >> 12) & 0x3FF
    imm11 = (delta >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def pad_payload(payload: bytes, alignment: int = 16) -> bytes:
    rem = len(payload) % alignment
    return payload if rem == 0 else payload + b"\x00" * (alignment - rem)

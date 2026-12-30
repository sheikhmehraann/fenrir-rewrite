from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple


class DerError(ValueError):
    pass


@dataclass
class DerNode:
    tag: int
    value: bytes
    children: List["DerNode"] | None = None

    @property
    def is_constructed(self) -> bool:
        return bool(self.tag & 0x20)

    def encode(self) -> bytes:
        body = (
            b"".join(child.encode() for child in self.children)
            if self.children is not None
            else self.value
        )
        return bytes([self.tag]) + encode_der_length(len(body)) + body


def encode_der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def read_tlv(data: bytes, offset: int = 0) -> Tuple[int, int, int, int]:
    if offset >= len(data):
        raise DerError("Unexpected end of DER input")

    tag = data[offset]
    if (tag & 0x1F) == 0x1F:
        raise DerError(f"High-tag-number form unsupported (tag 0x{tag:02x})")

    pos = offset + 1
    if pos >= len(data):
        raise DerError("Truncated DER length")

    first_len = data[pos]
    pos += 1
    if first_len == 0x80:
        raise DerError("Indefinite length is not valid in DER")

    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if pos + num_octets > len(data):
            raise DerError("Truncated long-form DER length")
        length = int.from_bytes(data[pos : pos + num_octets], "big")
        pos += num_octets

    end = pos + length
    if end > len(data):
        raise DerError("DER value extends past input buffer")

    return tag, pos, end, length


def decode_der(data: bytes, offset: int = 0) -> Tuple[DerNode, int]:
    tag, val_start, val_end, _ = read_tlv(data, offset)
    raw_val = data[val_start:val_end]

    if tag & 0x20:
        children: List[DerNode] = []
        cur = val_start
        while cur < val_end:
            child, cur = decode_der(data, cur)
            children.append(child)
        return DerNode(tag=tag, value=raw_val, children=children), val_end

    return DerNode(tag=tag, value=raw_val, children=None), val_end


def encode_bit_string(payload: bytes, unused_bits: int = 0) -> bytes:
    if not (0 <= unused_bits <= 7):
        raise DerError("unused_bits must be between 0 and 7")
    body = bytes([unused_bits]) + payload
    return b"\x03" + encode_der_length(len(body)) + body


def decode_bit_string(node: DerNode) -> bytes:
    if node.tag != 0x03 or not node.value:
        raise DerError("Expected non-empty BIT STRING (tag 0x03)")
    unused_bits = node.value[0]
    if unused_bits != 0:
        raise DerError(f"Expected byte-aligned BIT STRING, got {unused_bits} unused bits")
    return node.value[1:]

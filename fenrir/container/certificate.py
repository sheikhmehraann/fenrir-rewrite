from __future__ import annotations

from typing import Union

from .asn1 import (
    DerError,
    DerNode,
    decode_bit_string,
    decode_der,
    encode_bit_string,
    encode_der_length,
)
from .constants import InvalidCertificate

IMAGE_HASH_ALIGNMENT = 16
IMAGE_HASH_INDEX = 10
HEADER_HASH_INDEX = 14

IMAGE_HASH_OID_INDEX = IMAGE_HASH_INDEX - 1
HEADER_HASH_OID_INDEX = HEADER_HASH_INDEX - 1


class Certificate:
    def __init__(self, raw: bytes, header_hash: bytes, image_hash: bytes) -> None:
        self.raw = raw
        self.header_hash = header_hash
        self.image_hash = image_hash

    @classmethod
    def from_bytes(cls, raw: Union[bytes, bytearray]) -> "Certificate":
        raw_bytes = bytes(raw)
        try:
            root, remainder_off = decode_der(raw_bytes)
        except DerError as e:
            raise InvalidCertificate(f"Failed to decode DER: {e}") from e

        if remainder_off != len(raw_bytes):
            raise InvalidCertificate("Unexpected trailing data after certificate")

        try:
            assert root.children is not None
            inner = root.children[0]
            assert inner.children is not None
            image_hash = decode_bit_string(inner.children[IMAGE_HASH_INDEX])
            header_hash = decode_bit_string(inner.children[HEADER_HASH_INDEX])
        except (AssertionError, DerError, IndexError) as e:
            raise InvalidCertificate(f"Not in expected MediaTek cert2 format: {e}") from e

        return cls(raw_bytes, header_hash, image_hash)

    def encode_with_hashes(self, header_hash: bytes, image_hash: bytes) -> bytes:
        root, _ = decode_der(self.raw)
        assert root.children is not None
        inner = root.children[0]
        assert inner.children is not None

        inner.children[IMAGE_HASH_INDEX] = DerNode(
            tag=0x03, value=b"\x00" + bytes(image_hash), children=None
        )
        inner.children[HEADER_HASH_INDEX] = DerNode(
            tag=0x03, value=b"\x00" + bytes(header_hash), children=None
        )
        return root.encode()

    def build_hash_override_block(self, header_hash: bytes, image_hash: bytes) -> bytes:
        root, _ = decode_der(self.raw)
        assert root.children is not None
        inner = root.children[0]
        assert inner.children is not None

        header_oid = inner.children[HEADER_HASH_OID_INDEX].encode()
        image_oid = inner.children[IMAGE_HASH_OID_INDEX].encode()

        content = (
            header_oid
            + encode_bit_string(bytes(header_hash))
            + image_oid
            + encode_bit_string(bytes(image_hash))
        )
        return b"\xA0" + encode_der_length(len(content)) + content

    def matches(self, header_hash: bytes, image_hash: bytes) -> bool:
        return self.header_hash == bytes(header_hash) and self.image_hash == bytes(image_hash)

    def __repr__(self) -> str:
        return (
            f"Certificate(header_hash={self.header_hash.hex()}, "
            f"image_hash={self.image_hash.hex()})"
        )

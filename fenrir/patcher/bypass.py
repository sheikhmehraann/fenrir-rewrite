from __future__ import annotations

from enum import Enum
from typing import Callable, Dict, List, Union

from ..container import Certificate, LkImage
from ..container.asn1 import encode_bit_string


class CertBypass(Enum):
    OVERRIDE = "override"
    WRAP = "wrap"


def build_bypass_cert2_wrap(
    original_cert2: bytes, header_hash: bytes, image_hash: bytes
) -> bytes:
    cert = Certificate.from_bytes(original_cert2)
    verified_copy = encode_bit_string(bytes(original_cert2))
    forged_copy = cert.encode_with_hashes(header_hash, image_hash)
    return verified_copy + forged_copy


def build_bypass_cert2_override(
    original_cert2: bytes, header_hash: bytes, image_hash: bytes
) -> bytes:
    cert = Certificate.from_bytes(original_cert2)
    override = cert.build_hash_override_block(header_hash, image_hash)
    return override + bytes(original_cert2)


_BUILDERS: Dict[CertBypass, Callable[[bytes, bytes, bytes], bytes]] = {
    CertBypass.OVERRIDE: build_bypass_cert2_override,
    CertBypass.WRAP: build_bypass_cert2_wrap,
}


def apply_cert_bypass(
    image: LkImage,
    trailing: Union[bytes, bytearray] = b"",
    mode: CertBypass = CertBypass.WRAP,
) -> List[str]:
    signed: List[str] = []
    build = _BUILDERS[mode]

    for name, partition in image.partitions.items():
        if partition.cert2 is None:
            continue

        status = partition.matches_cert2()
        if status is None or status:
            continue

        if name != "lk":
            raise RuntimeError(
                f"Refusing to re-sign non-lk partition '{name}': "
                "ASN.1 cert2 bypass is only valid for 'lk'."
            )

        header_hash, image_hash = partition.compute_hashes()
        partition.cert2.data = build(bytes(partition.cert2.data), header_hash, image_hash)
        signed.append(name)

    if signed:
        image._rebuild_contents()
        if trailing:
            image.contents = bytearray(image.contents) + bytearray(trailing)

    return signed

from __future__ import annotations

import struct
from hashlib import sha256
from typing import Any, List, Optional, Tuple, Union

from .certificate import IMAGE_HASH_ALIGNMENT, Certificate
from .constants import InvalidCertificate, InvalidLkPartition, Magic, NeedleNotFoundError, Pattern
from .header import ImageHeader, ImageType


class LkPartition:
    def __init__(
        self,
        header: ImageHeader,
        data: bytes,
        end_offset: int,
        certs: Optional[List["LkPartition"]] = None,
        lk_address: Optional[int] = None,
    ) -> None:
        self.header = header
        self._data = data
        self.end_offset = end_offset
        self.certs = certs or []
        self.lk_address = lk_address

    @property
    def cert1(self) -> Optional["LkPartition"]:
        return self.certs[0] if len(self.certs) >= 1 else None

    @property
    def cert2(self) -> Optional["LkPartition"]:
        return self.certs[1] if len(self.certs) >= 2 else None

    def has_cert(self, cert_type: str = "") -> bool:
        if not cert_type:
            return len(self.certs) > 0
        return any(cert.header.name.startswith(cert_type) for cert in self.certs)

    def compute_hashes(self) -> Tuple[bytes, bytes]:
        header_hash = sha256(bytes(self.header)).digest()
        data = bytes(self.data)
        padding = (-len(data)) % IMAGE_HASH_ALIGNMENT
        data_hash = sha256(data + b"\x00" * padding).digest()
        return header_hash, data_hash

    def matches_cert2(self) -> Optional[bool]:
        if self.cert2 is None:
            return None
        try:
            cert = Certificate.from_bytes(self.cert2.data)
        except InvalidCertificate:
            return None
        header_hash, data_hash = self.compute_hashes()
        return cert.matches(header_hash, data_hash)

    def add_certificate(
        self,
        cert_data: Union[bytes, bytearray],
        cert_type: str = "cert1",
        image_type: Optional[ImageType] = None,
    ) -> "LkPartition":
        if cert_type not in ("cert1", "cert2"):
            raise ValueError(f"Invalid certificate type: {cert_type}")

        base_name = self.header.name
        cert_name = f"{cert_type}_{base_name}" if base_name != "lk" else cert_type

        cert_header = ImageHeader()
        cert_header.magic = self.header.magic
        cert_header.name = cert_name
        cert_header.data_size = len(cert_data)
        cert_header.memory_address = 0
        cert_header.mode = 0
        cert_header.image_list_end = 0

        if self.header.is_extended:
            cert_header.ext_magic = self.header.ext_magic
            cert_header.hdr_size = 512
            cert_header.hdr_version = 1
            cert_header.alignment = self.header.alignment

        if image_type:
            cert_header.image_type = image_type
        else:
            img_type = ImageType()
            img_type._group = ImageType.ImageGroup.GROUP_CERT.value
            img_type._id = (
                ImageType.ImageCertType.CERT1.value
                if cert_type == "cert1"
                else ImageType.ImageCertType.CERT2.value
            )
            cert_header.image_type = img_type

        cert_partition = LkPartition(header=cert_header, data=bytes(cert_data), end_offset=0)
        self.certs.append(cert_partition)
        return cert_partition

    def apply_patch(
        self,
        needle: Union[str, bytes, bytearray],
        patch: Union[str, bytes, bytearray],
    ) -> None:
        needle_bytes = bytes.fromhex(needle) if isinstance(needle, str) else bytes(needle)
        patch_bytes = bytes.fromhex(patch) if isinstance(patch, str) else bytes(patch)

        buf = bytearray(self._data)
        offset = buf.find(needle_bytes)
        if offset == -1:
            raise NeedleNotFoundError(needle_bytes)
        buf[offset : offset + len(patch_bytes)] = patch_bytes
        self.data = bytes(buf)

    @classmethod
    def _detect_load_address(
        cls,
        contents: Union[bytes, bytearray],
        data: Union[bytes, bytearray],
    ) -> Optional[int]:
        loadaddr_index = contents.find(Pattern.LOADADDR)
        if loadaddr_index != -1:
            return struct.unpack_from("<I", contents, loadaddr_index + 8)[0]

        off = 0
        limit = min(0x400, len(data) - 12)
        while off < limit:
            off = data.find(Pattern.PHYS_OFFSET, off, 0x400)
            if off == -1:
                break

            if data[off + 8 : off + 12] != Pattern.PHYS_OFFSET_SUB:
                off += 4
                continue

            ldr_insn = struct.unpack_from("<I", data, off + 4)[0]
            if (ldr_insn & 0xFF000000) != 0x58000000:
                off += 4
                continue

            imm19 = (ldr_insn >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            literal_off = (off + 4) + imm19 * 4

            if literal_off < 0 or literal_off + 8 > len(data):
                off += 4
                continue

            vaddr = struct.unpack_from("<Q", data, literal_off)[0]
            if (vaddr >> 48) != 0xFFFF:
                off += 4
                continue

            return vaddr - off

        return None

    @classmethod
    def from_bytes(cls, contents: Union[bytes, bytearray], offset: int = 0) -> "LkPartition":
        start_offset = 0x4040 if contents[:4] == b"BFBF" else 0
        try:
            header_contents = contents[start_offset : start_offset + 512]
            header = ImageHeader.from_buffer_copy(header_contents)
            if not header.is_header:
                raise InvalidLkPartition(
                    f"Invalid magic 0x{header.magic:x} at offset 0x{offset:x}"
                )

            end_offset = header.end_offset(offset)
            alignment = header.alignment if header.is_extended else 8
            if alignment and end_offset % alignment:
                end_offset += alignment - (end_offset % alignment)

            partition_data = bytes(contents[header.size : header.size + header.data_size])

            if header.name.lower() == "lk":
                raw_addr = header.memory_address
                if (raw_addr & 0xFFFFFFFF) == 0xFFFFFFFF:
                    lk_address = cls._detect_load_address(contents, partition_data)
                else:
                    lk_address = raw_addr
            else:
                lk_address = None

            return cls(
                header=header,
                data=partition_data,
                end_offset=end_offset,
                lk_address=lk_address,
            )
        except InvalidLkPartition:
            raise
        except Exception as e:
            raise InvalidLkPartition(f"Failed to parse partition: {e}") from e

    @classmethod
    def create(
        cls,
        name: str,
        data: Union[bytes, bytearray],
        memory_address: int = 0xFFFFFFFF,
        mode: int = 0xFFFFFFFF,
        image_type: Optional[ImageType] = None,
        use_extended: bool = False,
        alignment: int = 8,
    ) -> "LkPartition":
        if len(name) > 32:
            raise ValueError(f"Partition name too long: {name}")

        header = ImageHeader()
        header.magic = Magic.MAGIC
        if use_extended:
            header.ext_magic = Magic.EXT_MAGIC
            header.hdr_size = 512
            header.hdr_version = 1
            header.alignment = alignment
        header.name = name
        header.data_size = len(data)
        header.memory_address = memory_address
        header.mode = mode
        header.image_list_end = 0

        if image_type:
            header.image_type = image_type
        else:
            img_type = ImageType()
            img_type._group = ImageType.ImageGroup.GROUP_AP.value
            img_type._id = ImageType.ImageAPType.AP_BIN.value
            header.image_type = img_type

        return cls(header=header, data=bytes(data), end_offset=0)

    @property
    def data(self) -> bytes:
        return self._data

    @data.setter
    def data(self, value: bytes) -> None:
        self._data = value
        self.header.data_size = len(value)

    def __len__(self) -> int:
        return len(self.data)

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, LkPartition):
            return False
        return (
            bytes(self.header) == bytes(other.header)
            and self.data == other.data
            and self.certs == other.certs
        )

    def __bytes__(self) -> bytes:
        if self.header.data_size != len(self.data):
            raise ValueError(
                f"Header data size {self.header.data_size} does not match actual size {len(self.data)}"
            )

        alignment = self.header.alignment if self.header.is_extended else 8
        padding_size = (-self.header.data_size) % alignment if alignment else 0

        return (
            bytes(self.header)
            + bytes(self.data)
            + b"\x00" * padding_size
            + b"".join(bytes(cert) for cert in self.certs)
        )

from enum import IntEnum, unique
from typing import Final


@unique
class Magic(IntEnum):
    MAGIC = 0x58881688
    EXT_MAGIC = 0x58891689


@unique
class AddressingMode(IntEnum):
    NORMAL = -1
    BACKWARD = 0


class Pattern:
    LOADADDR: Final[bytes] = bytes.fromhex("10FF2FE1")
    PHYS_OFFSET: Final[bytes] = bytes.fromhex("0F000010")
    PHYS_OFFSET_SUB: Final[bytes] = bytes.fromhex("2F010FCB")


class ContainerError(Exception):
    pass


class InvalidLkPartition(ContainerError):
    pass


class InvalidCertificate(ContainerError):
    pass


class NeedleNotFoundError(ContainerError):
    def __init__(self, needle: bytes) -> None:
        self.needle = needle
        super().__init__(f"Pattern not found: {needle.hex()}")

from __future__ import annotations

from ctypes import Structure, c_char, c_uint, c_uint8, sizeof
from enum import IntEnum, unique
from typing import ClassVar, Union

from .constants import Magic


class ImageType(Structure):
    @unique
    class ImageGroup(IntEnum):
        GROUP_AP = 0x0
        GROUP_MD = 0x1
        GROUP_CERT = 0x2

    @unique
    class ImageAPType(IntEnum):
        AP_BIN = 0x0

    @unique
    class ImageMDType(IntEnum):
        MD_LTE = 0x0
        MD_C2K = 0x1

    @unique
    class ImageCertType(IntEnum):
        CERT1 = 0x0
        CERT1_MD = 0x1
        CERT2 = 0x2

    _fields_ = [
        ("_id", c_uint8),
        ("reserved0", c_uint8),
        ("reserved1", c_uint8),
        ("_group", c_uint8),
    ]

    _group_to_type_map_ = {
        ImageGroup.GROUP_AP: ImageAPType,
        ImageGroup.GROUP_MD: ImageMDType,
        ImageGroup.GROUP_CERT: ImageCertType,
    }

    _id: ClassVar[int]
    reserved0: ClassVar[int]
    reserved1: ClassVar[int]
    _group: ClassVar[int]

    @property
    def group(self) -> ImageGroup:
        return self.ImageGroup(self._group)

    @group.setter
    def group(self, value: ImageGroup) -> None:
        self._group = value.value

    @property
    def image_id(self) -> Union[ImageAPType, ImageMDType, ImageCertType]:
        if self.group == self.ImageGroup.GROUP_AP:
            return self.ImageAPType(self._id)
        if self.group == self.ImageGroup.GROUP_MD:
            return self.ImageMDType(self._id)
        if self.group == self.ImageGroup.GROUP_CERT:
            return self.ImageCertType(self._id)
        raise ValueError("Invalid image group value")

    @image_id.setter
    def image_id(self, value: Union[ImageAPType, ImageMDType, ImageCertType]) -> None:
        if self._group_to_type_map_.get(self.group) is not type(value):
            raise ValueError(f"Invalid image type for group {self.group}: {value}")
        self._id = value.value

    def __repr__(self) -> str:
        return f"ImageType(group={self.group.name}, id={self.image_id.name})"


class ImageHeader(Structure):
    _fields_ = [
        ("magic", c_uint),
        ("_dsize", c_uint),
        ("_cname", c_char * 32),
        ("_maddr", c_uint),
        ("mode", c_uint),
        ("ext_magic", c_uint),
        ("hdr_size", c_uint),
        ("hdr_version", c_uint),
        ("image_type", ImageType),
        ("image_list_end", c_uint),
        ("alignment", c_uint),
        ("_dsize_extend", c_uint),
        ("_maddr_extend", c_uint),
        ("_padding", c_char * 432),
    ]

    magic: ClassVar[int]
    _dsize: ClassVar[int]
    _cname: ClassVar[bytes]
    _maddr: ClassVar[int]
    mode: ClassVar[int]
    ext_magic: ClassVar[int]
    hdr_size: ClassVar[int]
    hdr_version: ClassVar[int]
    image_type: ClassVar[ImageType]
    image_list_end: ClassVar[int]
    alignment: ClassVar[int]
    _dsize_extend: ClassVar[int]
    _maddr_extend: ClassVar[int]
    _padding: ClassVar[bytes]

    def __str__(self) -> str:
        return (
            f"Partition Name  : {self.name}\n"
            f"Data Size       : {self.data_size} bytes\n"
            f"Addressing Mode : 0x{self.mode:08x}\n"
            f"Memory Address  : 0x{self.memory_address:08x}"
        )

    def end_offset(self, offset: int) -> int:
        return offset + self.size + self.data_size

    @property
    def is_header(self) -> bool:
        return self.magic == Magic.MAGIC

    @property
    def is_extended(self) -> bool:
        return self.ext_magic == Magic.EXT_MAGIC

    @property
    def name(self) -> str:
        return self._cname.decode("ascii", errors="replace")

    @name.setter
    def name(self, value: str) -> None:
        if len(value) > 32:
            raise ValueError("Name too long")
        self._cname = value.encode("ascii")

    @property
    def data_size(self) -> int:
        return (self._dsize_extend << 32) | self._dsize if self.is_extended else self._dsize

    @data_size.setter
    def data_size(self, value: int) -> None:
        if self.is_extended:
            self._dsize = value & 0xFFFFFFFF
            self._dsize_extend = (value >> 32) & 0xFFFFFFFF
        else:
            self._dsize = value & 0xFFFFFFFF

    @property
    def size(self) -> int:
        return self.hdr_size if self.is_extended else sizeof(ImageHeader)

    @size.setter
    def size(self, value: int) -> None:
        if not self.is_extended:
            raise AttributeError("size is read-only for legacy headers")
        self.hdr_size = value

    @property
    def memory_address(self) -> int:
        return (self._maddr_extend << 32) | self._maddr if self.is_extended else self._maddr

    @memory_address.setter
    def memory_address(self, value: int) -> None:
        if self.is_extended:
            self._maddr = value & 0xFFFFFFFF
            self._maddr_extend = (value >> 32) & 0xFFFFFFFF
        else:
            self._maddr = value & 0xFFFFFFFF

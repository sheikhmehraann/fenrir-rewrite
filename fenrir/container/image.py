from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Optional, Union

from .constants import InvalidLkPartition, Magic, NeedleNotFoundError
from .partition import LkPartition


class LkImage:
    def __init__(self, source: Union[str, Path, bytes, bytearray]) -> None:
        if isinstance(source, (str, Path)):
            self.path: Optional[str] = str(source)
            with open(source, "rb") as f:
                self.contents = bytearray(f.read())
        else:
            self.path = None
            self.contents = bytearray(source)

        self.partitions: OrderedDict[str, LkPartition] = OrderedDict()
        self.version: int = 1
        self._parse_partitions()
        self.version = 2 if any(k in self.partitions for k in ("aee", "bl2_ext")) else 1

    def _parse_partitions(self) -> None:
        offset = 0
        last_name = ""

        while offset < len(self.contents):
            try:
                partition = LkPartition.from_bytes(self.contents[offset:], offset)
            except InvalidLkPartition:
                if self.partitions:
                    break
                raise

            part_name = partition.header.name
            if partition.header.magic != Magic.MAGIC:
                raise InvalidLkPartition(
                    f"Invalid magic 0x{partition.header.magic:x} at offset 0x{offset:x}"
                )

            if part_name.startswith("cert"):
                if last_name not in self.partitions:
                    raise InvalidLkPartition("Certificate partition placed before data partition")
                self.partitions[last_name].certs.append(partition)
            elif part_name not in self.partitions:
                last_name = part_name
                self.partitions[last_name] = partition
            else:
                raise InvalidLkPartition(f"Duplicate partition name: {part_name}")

            if partition.header.is_extended and partition.header.image_list_end == 1:
                break

            offset = partition.end_offset
            if not partition.header.is_extended or partition.header.image_list_end not in (0, 1):
                if self._is_end_of_partitions(offset):
                    break

    def _is_end_of_partitions(self, offset: int) -> bool:
        if offset >= len(self.contents) or len(self.contents) - offset < 512:
            return True
        next_magic = int.from_bytes(self.contents[offset : offset + 4], "little")
        return next_magic != Magic.MAGIC

    def _rebuild_contents(self) -> None:
        if not self.partitions:
            self.contents = bytearray()
            return

        for partition in self.partitions.values():
            partition.header.image_list_end = 0
            for cert in partition.certs:
                cert.header.image_list_end = 0

        last_part = next(reversed(self.partitions.values()))
        if last_part.certs:
            last_part.certs[-1].header.image_list_end = 1
        else:
            last_part.header.image_list_end = 1

        new_contents = bytearray()
        for partition in self.partitions.values():
            raw = bytes(partition)
            partition.end_offset = len(new_contents) + len(raw)
            new_contents.extend(raw)
        self.contents = new_contents

    def add_partition(
        self,
        name: str,
        data: Union[bytes, bytearray],
        memory_address: int = 0,
        mode: int = 0,
        use_extended: Optional[bool] = None,
        alignment: int = 8,
    ) -> LkPartition:
        if name in self.partitions:
            raise ValueError(f"Partition '{name}' already exists")
        if use_extended is None:
            use_extended = len(data) > 0xFFFFFFFF or memory_address > 0xFFFFFFFF
        part = LkPartition.create(
            name=name,
            data=data,
            memory_address=memory_address,
            mode=mode,
            use_extended=use_extended,
            alignment=alignment,
        )
        self.partitions[name] = part
        self.version = 2 if any(k in self.partitions for k in ("aee", "bl2_ext")) else 1
        self._rebuild_contents()
        return part

    def remove_partition(self, name: str) -> None:
        if name not in self.partitions:
            raise KeyError(f"Partition '{name}' not found")
        del self.partitions[name]
        self.version = 2 if any(k in self.partitions for k in ("aee", "bl2_ext")) else 1
        self._rebuild_contents()

    def apply_patch(
        self,
        needle: Union[str, bytes, bytearray],
        patch: Union[str, bytes, bytearray],
        partition: Optional[str] = None,
    ) -> None:
        if partition is not None:
            if partition not in self.partitions:
                raise KeyError(f"Partition '{partition}' not found")
            self.partitions[partition].apply_patch(needle, patch)
            self._rebuild_contents()
            return

        needle_bytes = bytes.fromhex(needle) if isinstance(needle, str) else bytes(needle)
        patch_bytes = bytes.fromhex(patch) if isinstance(patch, str) else bytes(patch)
        offset = self.contents.find(needle_bytes)
        if offset == -1:
            raise NeedleNotFoundError(needle_bytes)
        self.contents[offset : offset + len(patch_bytes)] = patch_bytes

    def save(self, path: Union[str, Path]) -> None:
        with open(path, "wb") as f:
            f.write(self.contents)

    def __bytes__(self) -> bytes:
        return bytes(self.contents)

    def __len__(self) -> int:
        return len(self.partitions)

    def __repr__(self) -> str:
        return (
            f"LkImage(path={self.path}, version={self.version}, "
            f"partitions={len(self.partitions)}, size={len(self.contents)} bytes)"
        )

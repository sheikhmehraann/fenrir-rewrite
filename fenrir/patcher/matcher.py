from __future__ import annotations

from enum import Enum
from typing import List, Union


class MatchMode(Enum):
    FIRST = "first"
    ALL = "all"


class PatternMatcher:
    @staticmethod
    def hex_to_bytes(hex_str: str) -> bytes:
        cleaned = hex_str.replace(" ", "").replace("\t", "").replace("\n", "")
        if len(cleaned) % 2 != 0:
            raise ValueError(f"Odd-length hex string: {hex_str}")
        return bytes.fromhex(cleaned)

    @staticmethod
    def find_all(data: bytes, pattern: bytes) -> List[int]:
        if not pattern:
            return []
        offsets: List[int] = []
        start = 0
        while True:
            idx = data.find(pattern, start)
            if idx == -1:
                break
            offsets.append(idx)
            start = idx + 1
        return offsets

    @staticmethod
    def apply_patch_at(
        data: bytearray, offset: int, pattern: bytes, replacement: bytes
    ) -> None:
        if len(replacement) != len(pattern):
            raise ValueError(
                f"Patch length mismatch ({len(pattern)} -> {len(replacement)}); "
                "in-place binary patches must preserve length."
            )
        data[offset : offset + len(pattern)] = replacement

    @classmethod
    def select_offsets(
        cls, offsets: List[int], mode: Union[int, MatchMode]
    ) -> List[int]:
        if isinstance(mode, MatchMode):
            return offsets if mode == MatchMode.ALL else offsets[:1]
        if mode == -1:
            return offsets
        if 0 <= mode < len(offsets):
            return [offsets[mode]]
        return []

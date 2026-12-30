from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from ..container import LkImage, LkPartition
from .arch import encode_bl, pad_payload
from .matcher import MatchMode, PatternMatcher


@dataclass
class InjectionContext:
    image: LkImage
    lk: LkPartition
    base: int
    payload_dir: Path
    device_name: str


class Stage(ABC):
    def __init__(
        self,
        name: str,
        base_addr: int,
        pivot_addr: int,
        enabled: bool = True,
        description: str = "",
        **kwargs: Any,
    ) -> None:
        self.name = name
        self.base_addr = base_addr
        self.pivot_addr = pivot_addr
        self.enabled = enabled
        self.description = description
        self.stage_opts = kwargs

    @abstractmethod
    def load_payload(self, payload_dir: Path, device_name: str) -> bytes:
        pass

    def execute(self, ctx: InjectionContext) -> None:
        if not self.enabled:
            return

        payload = self.load_payload(ctx.payload_dir, ctx.device_name)
        data = bytearray(ctx.lk.data)

        payload_off = self.base_addr - ctx.base
        if payload_off < 0 or payload_off + len(payload) > len(data):
            raise ValueError(
                f"Target address 0x{self.base_addr:X} is outside 'lk' partition bounds"
            )
        data[payload_off : payload_off + len(payload)] = payload

        pivot_off = self.pivot_addr - ctx.base
        if pivot_off < 0 or pivot_off + 4 > len(data):
            raise ValueError(
                f"Pivot address 0x{self.pivot_addr:X} is outside 'lk' partition bounds"
            )
        data[pivot_off : pivot_off + 4] = encode_bl(self.pivot_addr, self.base_addr)

        ctx.lk.data = bytes(data)


class PayloadStage(Stage):
    def __init__(
        self,
        name: str,
        base_addr: int,
        pivot_addr: int,
        payload_file: str = "payload.bin",
        description: str = "",
        **kwargs: Any,
    ) -> None:
        super().__init__(name, base_addr, pivot_addr, description=description, **kwargs)
        self.payload_file = payload_file

    def load_payload(self, payload_dir: Path, device_name: str) -> bytes:
        payload_path = payload_dir / device_name.lower() / self.name / self.payload_file
        if not payload_path.exists():
            raise FileNotFoundError(f"Payload not found: {payload_path}")
        return pad_payload(payload_path.read_bytes())


class CustomPayloadStage(Stage):
    def __init__(
        self,
        name: str,
        base_addr: int,
        pivot_addr: int,
        payload_path: str,
        description: str = "",
        **kwargs: Any,
    ) -> None:
        super().__init__(name, base_addr, pivot_addr, description=description, **kwargs)
        self.payload_path = Path(payload_path)

    def load_payload(self, payload_dir: Path, device_name: str) -> bytes:
        if not self.payload_path.exists():
            raise FileNotFoundError(f"Custom payload not found: {self.payload_path}")
        return pad_payload(self.payload_path.read_bytes())


class InlinePayloadStage(Stage):
    def __init__(
        self,
        name: str,
        base_addr: int,
        pivot_addr: int,
        payload_data: bytes,
        description: str = "",
        **kwargs: Any,
    ) -> None:
        super().__init__(name, base_addr, pivot_addr, description=description, **kwargs)
        self.payload_data = payload_data

    def load_payload(self, payload_dir: Path, device_name: str) -> bytes:
        return pad_payload(self.payload_data)


class PatchStage(Stage):
    def __init__(
        self,
        name: str,
        pattern: Union[str, bytes],
        replacement: Union[str, bytes],
        match_mode: Union[int, MatchMode] = MatchMode.FIRST,
        partition: Optional[str] = None,
        description: str = "",
        **kwargs: Any,
    ) -> None:
        super().__init__(name, 0, 0, description=description, **kwargs)
        self.pattern = (
            PatternMatcher.hex_to_bytes(pattern) if isinstance(pattern, str) else pattern
        )
        self.replacement = (
            PatternMatcher.hex_to_bytes(replacement)
            if isinstance(replacement, str)
            else replacement
        )
        self.match_mode = match_mode
        self.partition = partition

    def load_payload(self, payload_dir: Path, device_name: str) -> bytes:
        return b""

    def execute(self, ctx: InjectionContext) -> None:
        if not self.enabled:
            return

        if self.partition is not None:
            if self.partition not in ctx.image.partitions:
                raise KeyError(
                    f"Partition '{self.partition}' not found for patch '{self.name}'"
                )
            targets: List[Tuple[str, LkPartition]] = [
                (self.partition, ctx.image.partitions[self.partition])
            ]
        else:
            targets = list(ctx.image.partitions.items())

        matches: List[Tuple[str, int]] = []
        for part_name, part in targets:
            for idx in PatternMatcher.find_all(part.data, self.pattern):
                matches.append((part_name, idx))

        if isinstance(self.match_mode, MatchMode):
            selected = matches if self.match_mode == MatchMode.ALL else matches[:1]
        elif self.match_mode == -1:
            selected = matches
        elif 0 <= self.match_mode < len(matches):
            selected = [matches[self.match_mode]]
        else:
            selected = []

        if not selected:
            raise LookupError(f"Pattern not found for patch '{self.name}'")

        by_partition: Dict[str, List[int]] = {}
        for part_name, offset in selected:
            by_partition.setdefault(part_name, []).append(offset)

        for part_name, offsets in by_partition.items():
            part = ctx.image.partitions[part_name]
            buf = bytearray(part.data)
            for offset in sorted(offsets, reverse=True):
                PatternMatcher.apply_patch_at(buf, offset, self.pattern, self.replacement)
            part.data = bytes(buf)


class StageFactory:
    @staticmethod
    def create_stage(name: str, config: Dict[str, Any]) -> Stage:
        stage_type = config.get("type", "payload")
        enabled = config.get("enabled", True)
        description = config.get("description", "")

        if stage_type == "payload":
            return PayloadStage(
                name,
                config["base"],
                config["pivot"],
                config.get("payload_file", "payload.bin"),
                description=description,
                enabled=enabled,
            )
        if stage_type == "custom":
            return CustomPayloadStage(
                name,
                config["base"],
                config["pivot"],
                config["payload_path"],
                description=description,
                enabled=enabled,
            )
        if stage_type == "inline":
            return InlinePayloadStage(
                name,
                config["base"],
                config["pivot"],
                bytes.fromhex(config["payload_hex"]),
                description=description,
                enabled=enabled,
            )
        if stage_type == "patch":
            raw_mode = config.get("match_mode", "first")
            if isinstance(raw_mode, str):
                mode: Union[int, MatchMode] = (
                    MatchMode.ALL
                    if raw_mode.lower() == "all"
                    else MatchMode.FIRST
                    if raw_mode.lower() == "first"
                    else int(raw_mode)
                )
            else:
                mode = raw_mode
            return PatchStage(
                name,
                config["pattern"],
                config["replacement"],
                mode,
                partition=config.get("partition"),
                description=description,
                enabled=enabled,
            )
        raise ValueError(f"Unknown stage type: {stage_type}")

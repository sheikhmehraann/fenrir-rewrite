from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional

from ..container import LkImage
from .bypass import CertBypass, apply_cert_bypass
from .stage import InjectionContext, Stage, StageFactory


class BootloaderInjector:
    def __init__(
        self,
        bootloader_path: str | Path,
        payload_dir: str | Path = "payloads/arm64/build",
        base: Optional[int] = None,
        device_name: Optional[str] = None,
    ) -> None:
        self.bootloader_path = Path(bootloader_path)
        self.payload_dir = Path(payload_dir)
        self.device_name = device_name or ""
        self.stages: Dict[str, Stage] = {}

        if not self.bootloader_path.exists():
            raise FileNotFoundError(f"Bootloader not found: {self.bootloader_path}")

        self.image = LkImage(self.bootloader_path)
        lk = self.image.partitions.get("lk")
        if lk is None:
            raise RuntimeError(f"No 'lk' partition found in {self.bootloader_path}")

        self.lk = lk
        resolved_base = base or lk.lk_address or lk.header.memory_address
        if resolved_base is None or (resolved_base & 0xFFFFFFFF) == 0xFFFFFFFF:
            raise RuntimeError("Unable to determine LK base address")
        self.base: int = resolved_base
        self._trailing: bytes = self._compute_trailing()
        self._finalized: bool = False

    def _compute_trailing(self) -> bytes:
        region_end = 0
        for partition in self.image.partitions.values():
            region_end = max(region_end, partition.end_offset)
            for cert in partition.certs:
                region_end = max(region_end, cert.end_offset)
        return bytes(self.image.contents[region_end:])

    def load_config(self, config_path: str | Path) -> None:
        config = json.loads(Path(config_path).read_text(encoding="utf-8"))
        if "stages" not in config:
            raise ValueError("Invalid config file: missing 'stages' key")

        self.stages.clear()
        for stage_name, stage_cfg in config["stages"].items():
            if isinstance(stage_cfg.get("base"), str):
                stage_cfg["base"] = int(stage_cfg["base"], 0)
            if isinstance(stage_cfg.get("pivot"), str):
                stage_cfg["pivot"] = int(stage_cfg["pivot"], 0)
            self.stages[stage_name] = StageFactory.create_stage(stage_name, stage_cfg)

    def add_stage(self, stage: Stage) -> None:
        self.stages[stage.name] = stage

    def inject_all(self, strict: bool = False) -> Dict[str, List[str]]:
        ctx = InjectionContext(
            image=self.image,
            lk=self.lk,
            base=self.base,
            payload_dir=self.payload_dir,
            device_name=self.device_name,
        )
        applied: List[str] = []
        skipped: List[str] = []

        for stage_name, stage in self.stages.items():
            if not stage.enabled:
                skipped.append(stage_name)
                continue
            try:
                stage.execute(ctx)
                applied.append(stage_name)
            except (FileNotFoundError, LookupError) as exc:
                if strict:
                    raise
                skipped.append(f"{stage_name}: {exc}")

        return {"applied": applied, "skipped": skipped}

    def apply_cert_bypass(self, mode: CertBypass = CertBypass.WRAP) -> List[str]:
        signed = apply_cert_bypass(self.image, self._trailing, mode=mode)
        if signed:
            self._finalized = True
        return signed

    def save(self, output_path: str | Path) -> None:
        if not self._finalized:
            self.image._rebuild_contents()
            if self._trailing:
                self.image.contents = bytearray(self.image.contents) + bytearray(self._trailing)
            self._finalized = True

        Path(output_path).write_bytes(bytes(self.image.contents))

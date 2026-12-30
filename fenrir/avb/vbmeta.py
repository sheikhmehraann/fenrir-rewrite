from __future__ import annotations

import os
import shutil
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

AVB_MAGIC = b"AVB0"
AVB_FLAG_HASHTREE_DISABLED = 2


@dataclass
class VBMetaInfo:
    size: int
    version_major: int
    version_minor: int
    algorithm_type: int
    rollback_index: int
    flags: int
    release_string: str


def inspect_vbmeta(path: str | Path) -> VBMetaInfo:
    data = Path(path).read_bytes()
    if len(data) < 256 or data[:4] != AVB_MAGIC:
        raise ValueError(f"Invalid AVB0 header in {path}")

    major, minor = struct.unpack_from(">II", data, 4)
    algo = struct.unpack_from(">I", data, 0x1C)[0]
    rollback_index = struct.unpack_from(">Q", data, 0x70)[0]
    flags = struct.unpack_from(">I", data, 0x78)[0]
    release_raw = data[0x80:0xB0].split(b"\x00", 1)[0]
    return VBMetaInfo(
        size=len(data),
        version_major=major,
        version_minor=minor,
        algorithm_type=algo,
        rollback_index=rollback_index,
        flags=flags,
        release_string=release_raw.decode("ascii", errors="replace"),
    )


def _env_with_openssl() -> dict[str, str]:
    env = os.environ.copy()
    if shutil.which("openssl", path=env.get("PATH")):
        return env
    for candidate in (
        r"C:\Program Files\Git\usr\bin",
        r"C:\Program Files\Git\mingw64\bin",
    ):
        if Path(candidate, "openssl.exe").is_file():
            env["PATH"] = f"{candidate}{os.pathsep}{env.get('PATH', '')}"
            return env
    return env


def patch_vbmeta_flags(
    stock_path: str | Path,
    output_path: str | Path,
    key_path: str | Path,
    avbtool_path: Optional[str | Path] = None,
    flags: int = AVB_FLAG_HASHTREE_DISABLED,
) -> VBMetaInfo:
    stock = Path(stock_path)
    out = Path(output_path)
    key = Path(key_path)
    info = inspect_vbmeta(stock)

    tool = Path(avbtool_path) if avbtool_path else Path(__file__).resolve().parents[2] / "avbtool.py"
    if not tool.exists():
        raise FileNotFoundError(f"avbtool.py not found at {tool}")

    import sys

    cmd = [
        sys.executable,
        str(tool),
        "make_vbmeta_image",
        "--output",
        str(out),
        "--key",
        str(key),
        "--algorithm",
        "SHA256_RSA2048",
        "--flag",
        str(flags),
        "--rollback_index",
        str(info.rollback_index),
        "--padding_size",
        str(info.size),
        "--include_descriptors_from_image",
        str(stock),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, env=_env_with_openssl())
    if res.returncode != 0:
        raise RuntimeError(f"avbtool failed: {res.stderr.strip()}")
    return inspect_vbmeta(out)

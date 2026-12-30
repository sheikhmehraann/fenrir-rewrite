from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from .avb import inspect_vbmeta, patch_vbmeta_flags
from .container import LkImage
from .devices import ARMV7_PATCHES, DEVICES, get_device
from .patcher import BootloaderInjector, CertBypass


def _cmd_list_devices(_args: argparse.Namespace) -> int:
    print(f"Registered ARMv8 devices ({len(DEVICES)}):")
    for dev in DEVICES:
        print(f"  {dev.name:12s} {dev.description} (bypass={dev.cert_bypass.value}, stages={len(dev.stages)})")
    print(f"\nGeneric ARMv7/Thumb-2 presets ({len(ARMV7_PATCHES)}):")
    for name, st in ARMV7_PATCHES.items():
        print(f"  {name:14s} {st.description}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    img = LkImage(args.image)
    print(f"Image   : {args.image}")
    print(f"Format  : MediaTek Container v{img.version}")
    print(f"Size    : {len(img.contents)} bytes")
    print(f"Entries : {len(img.partitions)}")
    for name, part in img.partitions.items():
        addr = f"0x{part.lk_address:016x}" if part.lk_address is not None else f"0x{part.header.memory_address:08x}"
        cert_info = ", ".join(c.header.name for c in part.certs) or "none"
        cert2_ok = part.matches_cert2()
        cert2_str = "match" if cert2_ok is True else "mismatch" if cert2_ok is False else "unparseable/none"
        print(
            f"  {name:12s} size=0x{len(part.data):06x} addr={addr} "
            f"certs=[{cert_info}] cert2={cert2_str}"
        )
    return 0


def _cmd_inject(args: argparse.Namespace) -> int:
    dev = get_device(args.device)
    inj = BootloaderInjector(
        bootloader_path=args.bootloader,
        payload_dir=args.payloads,
        device_name=dev.name,
    )
    for stage in dev.stages.values():
        inj.add_stage(stage)

    result = inj.inject_all(strict=args.strict)
    print(f"Applied ({len(result['applied'])}): {', '.join(result['applied'])}")
    if result["skipped"]:
        print(f"Skipped ({len(result['skipped'])}):")
        for item in result["skipped"]:
            print(f"  - {item}")

    bypass_mode = CertBypass(args.bypass) if args.bypass else dev.cert_bypass
    signed = inj.apply_cert_bypass(mode=bypass_mode)
    if signed:
        print(f"Re-signed ({bypass_mode.value}): {', '.join(signed)}")

    out = Path(args.output or f"{dev.name.lower()}-fenrir.bin")
    inj.save(out)
    print(f"Wrote {out} ({out.stat().st_size} bytes)")
    return 0


def _cmd_patch_armv7(args: argparse.Namespace) -> int:
    inj = BootloaderInjector(bootloader_path=args.bootloader)
    for st in ARMV7_PATCHES.values():
        inj.add_stage(st)
    result = inj.inject_all(strict=False)
    print(f"Applied ({len(result['applied'])}): {', '.join(result['applied'])}")
    bypass_mode = CertBypass(args.bypass)
    signed = inj.apply_cert_bypass(mode=bypass_mode)
    if signed:
        print(f"Re-signed ({bypass_mode.value}): {', '.join(signed)}")
    inj.save(args.output)
    print(f"Wrote {args.output}")
    return 0


def _cmd_vbmeta(args: argparse.Namespace) -> int:
    if args.output:
        info = patch_vbmeta_flags(args.image, args.output, args.key)
        print(f"Wrote {args.output} ({info.size} bytes, flags={info.flags}, rollback={info.rollback_index})")
    else:
        info = inspect_vbmeta(args.image)
        print(
            f"VBMeta {info.version_major}.{info.version_minor}: size={info.size}, "
            f"flags={info.flags}, rollback={info.rollback_index}, release={info.release_string!r}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fenrir",
        description="Unified MediaTek LittleKernel container, patcher, and payload toolkit",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list-devices", help="List supported ARMv8 devices and ARMv7 presets")
    p_list.set_defaults(func=_cmd_list_devices)

    p_insp = sub.add_parser("inspect", help="Inspect a MediaTek LK container image")
    p_insp.add_argument("image", help="Path to lk.img / bootloader image")
    p_insp.set_defaults(func=_cmd_inspect)

    p_inj = sub.add_parser("inject", help="Inject payloads and patches for a target device")
    p_inj.add_argument("device", help="Device codename (e.g. pacman, tetris, x6871)")
    p_inj.add_argument("bootloader", help="Input stock lk.img path")
    p_inj.add_argument("-o", "--output", help="Output image path")
    p_inj.add_argument("-p", "--payloads", default="payloads/arm64/build", help="Compiled payload directory")
    p_inj.add_argument("-b", "--bypass", choices=["wrap", "override"], help="Override cert2 bypass mode")
    p_inj.add_argument("--strict", action="store_true", help="Fail if any stage/pattern does not match")
    p_inj.set_defaults(func=_cmd_inject)

    p_v7 = sub.add_parser("patch-armv7", help="Apply generic ARMv7/Thumb-2 LK patches")
    p_v7.add_argument("bootloader", help="Input stock lk.img path")
    p_v7.add_argument("-o", "--output", required=True, help="Output image path")
    p_v7.add_argument("-b", "--bypass", choices=["wrap", "override"], default="wrap", help="cert2 bypass mode")
    p_v7.set_defaults(func=_cmd_patch_armv7)

    p_vb = sub.add_parser("vbmeta", help="Inspect or re-sign vbmeta with flags=2 (hashtree disabled)")
    p_vb.add_argument("image", help="Input stock vbmeta.img")
    p_vb.add_argument("-o", "--output", help="Output vbmeta_disabled.img (omit to inspect only)")
    p_vb.add_argument("-k", "--key", default="testkey_rsa2048.pem", help="RSA signing key PEM")
    p_vb.set_defaults(func=_cmd_vbmeta)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

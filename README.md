# Fenrir

Unified MediaTek LittleKernel (LK) container toolkit, binary patch engine, and bare-metal ARM64/ARM32 payload framework.

This repository consolidates the full MediaTek LK stack into a single standalone codebase with zero external Python runtime dependencies:

- `fenrir.container` (rewritten `liblk`): MediaTek Container v1/v2 header, partition, and certificate parser/serializer, backed by a pure-Python ASN.1 DER encoder/decoder.
- `fenrir.patcher` (rewritten `lkpatcher` + `fenrir` injector): AArch64 and ARMv7/Thumb-2 branch encoders, hex pattern matcher, stage executor, and `cert2` bypass builders (`wrap` and `override`).
- `fenrir.devices`: Device profiles for 15 ARMv8 MediaTek devices (Nothing Phone 2a/2a Plus, CMF Phone 1, Infinix GT 20 Pro `16.3.0.165`, Tecno/itel/Lenovo/Xiaomi/Zinwa targets) plus generic ARMv7/Thumb-2 presets.
- `fenrir.avb`: Android Verified Boot (`vbmeta`) header inspector and `flags=2` (`HASHTREE_DISABLED`) re-signing wrapper.
- `payloads/arm64`: Bare-metal AArch64 multi-stage payloads (`stage1`, `stage2`, `stage3`) for modern MediaTek Dimensity/Helio SoCs.
- `payloads/arm32`: Kconfig/Makefile ARMv7 payload system (`kaeru`) covering 22 vendor board families.

---

## Architecture

### 1. MediaTek Container Format and `cert2` Bypass

MediaTek LittleKernel images pack one or more partitions (`lk`, and on Container v2 also `bl2_ext`, `aee`, `lk_main_dtb`, `lk_dtbo`) behind 512-byte `0x58881688` headers, each followed by `cert1` and `cert2` DER blobs.

When `lk` is modified, `fenrir` updates `cert2` using one of two modes:

- `override` (`CertBypass.OVERRIDE`): Prepends a DER Context-Specific constructed `[0]` (`0xA0`) block containing the updated header SHA-256 and 16-byte-aligned image SHA-256 ahead of the stock `cert2`.
- `wrap` (`CertBypass.WRAP`): Wraps the unmodified `cert2` inside a DER `BIT STRING` (`0x03`) and appends a re-encoded `cert2` carrying the new header and image SHA-256 digests.

### 2. Bare-Metal Payloads

- **ARM64 (`payloads/arm64`)**: Hooks `lk` via an AArch64 `bl` instruction at the device's pivot address, executes freestanding C/Assembly in EL1, and restores the displaced instruction before returning to LK.
- **ARM32 (`payloads/arm32`)**: Kconfig-driven ARMv7/Thumb-2 payload framework supporting 22 vendor families (`amazon`, `bq`, `digit`, `energy`, `honor`, `huawei`, `infinix`, `lenovo`, `lg`, `meizu`, `motorola`, `nokia`, `nuu`, `oppo`, `oukitel`, `realme`, `samsung`, `sony`, `tdtech`, `tecno`, `vivo`, `xiaomi`).

---

## Usage

Run directly from the repository root with Python 3.10+ (no third-party packages required):

```bash
# List all supported ARMv8 devices and ARMv7 presets
python -m fenrir list-devices

# Inspect a MediaTek LK container
python -m fenrir inspect path/to/lk.img

# Inject payloads and patches for a target device
python -m fenrir inject x6871 path/to/lk.img -o x6871-fenrir.bin

# Apply generic ARMv7/Thumb-2 patches
python -m fenrir patch-armv7 path/to/lk.img -o lk-patched.bin

# Inspect or re-sign vbmeta with flags=2 (requires avbtool.py and openssl)
python -m fenrir vbmeta path/to/vbmeta.img
python -m fenrir vbmeta path/to/vbmeta.img -o vbmeta_disabled.img -k testkey_rsa2048.pem
```

Optional editable install:

```bash
pip install -e .
fenrir list-devices
```

---

## Building Payloads

### ARM64 (`payloads/arm64`)

```bash
make -C payloads/arm64 DEVICE=pacman CROSS_COMPILE=aarch64-linux-gnu-
```

### ARM32 (`payloads/arm32`)

```bash
cd payloads/arm32
bash scripts/build-all.sh
```

---

## Testing and CI

Run the unit test suite locally:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions (`.github/workflows/ci.yml`) runs three jobs on every push and pull request:

1. `python-tests`: Runs `unittest` across Python 3.10, 3.12, and 3.13 and verifies `python -m fenrir list-devices`.
2. `build-arm64-payloads`: Compiles `payloads/arm64` for `pacman`, `tetris`, `lg8n`, and `q25` using `gcc-aarch64-linux-gnu`.
3. `build-arm32-payloads`: Compiles all 22 vendor configurations in `payloads/arm32` using `gcc-arm-linux-gnueabihf`.

---

## License

GNU General Public License v3.0 or later (`LICENSE`).

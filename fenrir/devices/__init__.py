from .mediatek_v7 import ARMV7_PATCHES
from .mediatek_v8 import DEVICES
from .registry import Device

__all__ = ["ARMV7_PATCHES", "DEVICES", "Device", "get_device"]


def get_device(name: str) -> Device:
    key = name.lower()
    for dev in DEVICES:
        if dev.name.lower() == key:
            return dev
    available = ", ".join(d.name for d in DEVICES)
    raise KeyError(f"Unknown device '{name}'. Available: {available}")

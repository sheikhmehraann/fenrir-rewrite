from __future__ import annotations

from typing import Dict

from ..patcher import MatchMode, PatchStage

# Generic Thumb-2 / ARMv7 LittleKernel patches (from lkpatcher)
ARMV7_PATCHES: Dict[str, PatchStage] = {
    "fastboot_0": PatchStage(
        "fastboot_0",
        pattern="2de9f04fadf5ac5d",
        replacement="00207047",
        match_mode=MatchMode.ALL,
        partition="lk",
        description="Unlock fastboot command gating (variant 1)",
    ),
    "fastboot_1": PatchStage(
        "fastboot_1",
        pattern="f0b5adf5925d",
        replacement="00207047",
        match_mode=MatchMode.ALL,
        partition="lk",
        description="Unlock fastboot command gating (variant 2)",
    ),
    "dm_verity_0": PatchStage(
        "dm_verity_0",
        pattern="30b583b002ab0022",
        replacement="00207047",
        match_mode=MatchMode.ALL,
        partition="lk",
        description="Bypass dm-verity check (variant 1)",
    ),
    "dm_verity_1": PatchStage(
        "dm_verity_1",
        pattern="022800d0704738b53224e0f7",
        replacement="00207047",
        match_mode=MatchMode.ALL,
        partition="lk",
        description="Bypass dm-verity check (variant 2)",
    ),
    "orange_state_0": PatchStage(
        "orange_state_0",
        pattern="08b50a4b7b441b681b68022b",
        replacement="00207047",
        match_mode=MatchMode.ALL,
        partition="lk",
        description="Suppress orange state warning (variant 1)",
    ),
    "orange_state_1": PatchStage(
        "orange_state_1",
        pattern="08b50e4b7b441b681b68022b",
        replacement="00207047",
        match_mode=MatchMode.ALL,
        partition="lk",
        description="Suppress orange state warning (variant 2)",
    ),
    "red_state": PatchStage(
        "red_state",
        pattern="f0b5002489b0",
        replacement="00207047",
        match_mode=MatchMode.ALL,
        partition="lk",
        description="Suppress red state warning",
    ),
}

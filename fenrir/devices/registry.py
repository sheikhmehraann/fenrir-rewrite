from __future__ import annotations

from dataclasses import dataclass
from typing import Dict

from ..patcher import CertBypass, Stage


@dataclass
class Device:
    name: str
    description: str
    stages: Dict[str, Stage]
    cert_bypass: CertBypass = CertBypass.WRAP

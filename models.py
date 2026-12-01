from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Signature:
    match: str
    type: str = "all"
    severity: str = "medium"
    category: str = "unknown"
    reason: str = ""
    note: Optional[str] = None
    flags: Optional[List[str]] = None
    hashes: Optional[List[str]] = None
    normalized_match: str = ""


@dataclass
class SignatureDatabase:
    version: str = "1.0.0"
    updated: str = ""
    entries: List[Signature] = field(default_factory=list)


@dataclass
class Detection:
    signature: Signature
    source: str
    path: str


@dataclass
class ScanStats:
    processes: int = 0
    modules: int = 0
    files: int = 0
    registry_keys: int = 0
    jars_inspected: int = 0  # Счетчик проверенных JAR при deep-scan


@dataclass
class ScanResult:
    stats: ScanStats = field(default_factory=ScanStats)
    detections: List[Detection] = field(default_factory=list)
    whitelist: List[str] = field(default_factory=list)
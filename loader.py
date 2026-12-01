import sys
import json
from pathlib import Path
from typing import Optional

from models import Signature, SignatureDatabase
from normalizer import normalize


def _get_base_path() -> Path:
    """
    Возвращает путь к ресурсам.
    Если запущено как PyInstaller .exe — вернёт временную папку _MEIPASS.
    Если как обычный скрипт — папку со скриптом.
    """
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent


def _parse_entry(raw: dict) -> Signature:
    sig = Signature(
        match=raw.get("match", ""),
        type=raw.get("type", "all"),
        severity=raw.get("severity", "medium"),
        category=raw.get("category", "unknown"),
        reason=raw.get("reason", ""),
        note=raw.get("note"),
        flags=raw.get("flags"),
        hashes=raw.get("hashes"),
    )
    sig.normalized_match = normalize(sig.match)
    return sig


def load_from_file(path: str) -> SignatureDatabase:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    entries = [_parse_entry(e) for e in data.get("entries", [])]
    return SignatureDatabase(
        version=data.get("version", "1.0.0"),
        updated=data.get("updated", ""),
        entries=entries,
    )


def load_embedded() -> SignatureDatabase:
    base = _get_base_path()
    path = base / "signatures.json"
    if not path.exists():
        raise FileNotFoundError(f"signatures.json не найден в {base}")
    return load_from_file(str(path))


def merge(default: SignatureDatabase, user: Optional[SignatureDatabase]) -> SignatureDatabase:
    if user is None:
        return default
    by_match = {e.match.lower(): e for e in default.entries}
    for e in user.entries:
        by_match[e.match.lower()] = e
    return SignatureDatabase(
        version=user.version,
        updated=user.updated,
        entries=list(by_match.values()),
    )
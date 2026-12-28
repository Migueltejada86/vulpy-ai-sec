"""Content-addressed disk cache to avoid redundant LLM calls and cut token costs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Optional


class ResponseCache:
    """Stores LLM responses keyed by SHA-256 of (namespace, model, payload)."""

    def __init__(self, cache_dir: Path, enabled: bool = True) -> None:
        self.cache_dir = cache_dir
        self.enabled = enabled
        if self.enabled:
            self.cache_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _make_key(namespace: str, model: str, payload: str) -> str:
        raw = f"{namespace}|{model}|{payload}".encode("utf-8", errors="ignore")
        return hashlib.sha256(raw).hexdigest()

    def get(self, namespace: str, model: str, payload: str) -> Optional[Any]:
        if not self.enabled:
            return None
        path = self.cache_dir / f"{self._make_key(namespace, model, payload)}.json"
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def set(self, namespace: str, model: str, payload: str, value: Any) -> None:
        if not self.enabled:
            return
        path = self.cache_dir / f"{self._make_key(namespace, model, payload)}.json"
        try:
            path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception:
            pass

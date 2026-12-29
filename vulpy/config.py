"""Runtime configuration for Vulpy."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from vulpy.models import AuditMetadata, Severity

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    def load_dotenv(*_args, **_kwargs) -> bool:
        return False


class VulpyConfig(BaseModel):
    target_path: Path
    fail_on: Severity = Severity.HIGH
    provider: Literal["auto", "groq", "openai", "gemini", "ollama", "none"] = "auto"
    model: str = ""
    language: Literal["es", "en"] = "es"
    enable_sast: bool = True
    enable_sca: bool = True
    enable_secrets: bool = True
    include_test_secrets: bool = False
    enable_sbom: bool = True
    enable_llm: bool = True
    enable_patch_verification: bool = True
    max_llm_findings: int = 15
    cache_dir: Path = Field(default_factory=lambda: Path(".vulpy-cache"))
    use_cache: bool = True
    llm_timeout_seconds: int = 45
    audit_meta: AuditMetadata = Field(default_factory=AuditMetadata)
    exclude_dirs: tuple[str, ...] = (
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".vulpy-cache",
        "dist",
        "build",
    )

    @classmethod
    def from_env(cls, target_path: str | Path, **overrides) -> "VulpyConfig":
        load_dotenv()
        env_provider = os.getenv("VULPY_PROVIDER", "auto").strip().lower()
        if env_provider not in {"auto", "groq", "openai", "gemini", "ollama", "none"}:
            env_provider = "auto"
        env_lang = os.getenv("VULPY_LANG", "es").strip().lower()
        if env_lang not in {"es", "en"}:
            env_lang = "es"

        defaults = {
            "target_path": Path(target_path),
            "provider": env_provider,
            "language": env_lang,
        }
        defaults.update({k: v for k, v in overrides.items() if v is not None})
        return cls(**defaults)

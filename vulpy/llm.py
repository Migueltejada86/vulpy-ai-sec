"""Lightweight multi-provider LLM client (Groq, OpenAI, Gemini, Ollama) with disk cache."""

from __future__ import annotations

import http.client
import json
import os
import re
from typing import Any, Optional
from urllib.parse import urlparse

from vulpy.cache import ResponseCache
from vulpy.config import VulpyConfig


class LLMClient:
    """Zero-SDK OpenAI-compatible HTTP client supporting Groq, OpenAI, Gemini, and Ollama."""

    PROVIDER_DEFAULTS = {
        "groq": {
            "url": "https://api.groq.com/openai/v1/chat/completions",
            "env_key": "GROQ_API_KEY",
            "model_env": "GROQ_MODEL",
            "default_model": "llama-3.3-70b-versatile",
        },
        "openai": {
            "url": "https://api.openai.com/v1/chat/completions",
            "env_key": "OPENAI_API_KEY",
            "model_env": "OPENAI_MODEL",
            "default_model": "gpt-4o-mini",
        },
        "gemini": {
            "url": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            "env_key": "GEMINI_API_KEY",
            "model_env": "GEMINI_MODEL",
            "default_model": "gemini-2.0-flash",
        },
        "ollama": {
            "url": "",
            "env_key": "OLLAMA_API_KEY",
            "model_env": "OLLAMA_MODEL",
            "default_model": "qwen2.5-coder:7b",
        },
    }

    def __init__(self, config: VulpyConfig, cache: Optional[ResponseCache] = None) -> None:
        self.config = config
        self.cache = cache or ResponseCache(config.cache_dir, enabled=config.use_cache)
        self.provider: str = "none"
        self.model: str = ""
        self.api_key: str = ""
        self.base_url: str = ""
        self.warnings: list[str] = []
        self._resolve_provider()

    @property
    def enabled(self) -> bool:
        return self.config.enable_llm and self.provider != "none"

    def _resolve_provider(self) -> None:
        if not self.config.enable_llm or self.config.provider == "none":
            self.provider = "none"
            return

        requested = self.config.provider
        if requested == "auto":
            for candidate in ("groq", "openai", "gemini"):
                env_key = self.PROVIDER_DEFAULTS[candidate]["env_key"]
                if os.getenv(env_key, "").strip():
                    requested = candidate
                    break
            else:
                if os.getenv("OLLAMA_BASE_URL", "").strip():
                    requested = "ollama"
                else:
                    self.provider = "none"
                    return

        spec = self.PROVIDER_DEFAULTS.get(requested)
        if not spec:
            self.provider = "none"
            return

        if requested == "ollama":
            base = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
            self.base_url = f"{base}/v1/chat/completions"
            self.api_key = os.getenv("OLLAMA_API_KEY", "ollama")
        else:
            api_key = os.getenv(spec["env_key"], "").strip()
            if not api_key:
                self.warnings.append(
                    f"Provider '{requested}' requested but {spec['env_key']} is not set. Running without LLM."
                )
                self.provider = "none"
                return
            self.base_url = spec["url"]
            self.api_key = api_key

        self.provider = requested
        self.model = (
            self.config.model.strip()
            or os.getenv(spec["model_env"], "").strip()
            or spec["default_model"]
        )

    def complete_text(
        self,
        namespace: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
    ) -> Optional[str]:
        if not self.enabled:
            return None

        cache_payload = f"{system_prompt}\n---\n{user_prompt}"
        cached = self.cache.get(namespace, f"{self.provider}:{self.model}", cache_payload)
        if isinstance(cached, str):
            return cached

        parsed_url = urlparse(self.base_url)
        if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
            self.warnings.append(f"Invalid LLM endpoint URL scheme: {self.base_url}")
            return None

        body = json.dumps(
            {
                "model": self.model,
                "temperature": temperature,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "vulpy-ai-sec/2.0",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        path = parsed_url.path or "/"
        if parsed_url.query:
            path = f"{path}?{parsed_url.query}"

        conn_cls = (
            http.client.HTTPSConnection
            if parsed_url.scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(parsed_url.hostname, parsed_url.port, timeout=self.config.llm_timeout_seconds)
        try:
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            raw_resp = resp.read().decode("utf-8", errors="ignore")
            if resp.status >= 400:
                self.warnings.append(
                    f"LLM call ({self.provider}/{self.model}) returned HTTP {resp.status}."
                )
                return None
            data = json.loads(raw_resp)
            content = data["choices"][0]["message"]["content"]
            if isinstance(content, str):
                self.cache.set(namespace, f"{self.provider}:{self.model}", cache_payload, content)
                return content
        except (http.client.HTTPException, TimeoutError, KeyError, ValueError, OSError) as exc:
            self.warnings.append(f"LLM call ({self.provider}/{self.model}) failed: {exc}")
        finally:
            conn.close()
        return None

    def complete_json(
        self,
        namespace: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
    ) -> Optional[Any]:
        text = self.complete_text(namespace, system_prompt, user_prompt, temperature=temperature)
        if not text:
            return None
        return extract_json(text)


def extract_json(raw: str) -> Optional[Any]:
    """Robustly extract a JSON object or array from an LLM response."""
    cleaned = raw.strip()
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned, re.IGNORECASE)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    candidates = []
    for opener, closer in (("{", "}"), ("[", "]")):
        start = cleaned.find(opener)
        end = cleaned.rfind(closer)
        if start != -1 and end != -1 and end > start:
            candidates.append((start, end))
    for start, end in sorted(candidates, key=lambda pair: pair[0]):
        try:
            return json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError:
            continue
    return None

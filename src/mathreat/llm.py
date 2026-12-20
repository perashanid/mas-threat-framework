"""LLM client (Google Gemini) with JSON output, disk cache, rate limiting, retries
and token/latency accounting. All calls can be written to the audit ledger.

The cache makes experiments reproducible and cheap to re-run: identical
(model, system, prompt) triples return the stored response.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / "data" / "llm_cache"
DEFAULT_MODEL = os.environ.get("MATHREAT_MODEL", "gemini-3.5-flash-lite")


def _load_env():
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


@dataclass
class Usage:
    calls: int = 0
    cached: int = 0
    prompt_tokens: int = 0
    output_tokens: int = 0
    latency_s: float = 0.0
    errors: int = 0

    def add(self, other: "Usage"):
        for k in self.__dataclass_fields__:
            setattr(self, k, getattr(self, k) + getattr(other, k))


class LLMError(RuntimeError):
    pass


@dataclass
class LLM:
    model: str = DEFAULT_MODEL
    min_interval: float = float(os.environ.get("MATHREAT_MIN_INTERVAL", "4.2"))   # free-tier friendly
    max_retries: int = 8
    temperature: float = 0.0
    ledger: object | None = None
    usage: Usage = field(default_factory=Usage)
    _last: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self):
        _load_env()
        CACHE.mkdir(parents=True, exist_ok=True)
        self._client = None

    @property
    def client(self):
        if self._client is None:
            from google import genai
            key = os.environ.get("GEMINI_API_KEY")
            if not key:
                raise LLMError("GEMINI_API_KEY not set (put it in .env)")
            self._client = genai.Client(api_key=key)
        return self._client

    def _key(self, system, prompt):
        return hashlib.sha256(f"{self.model}\n{self.temperature}\n{system}\n{prompt}".encode()).hexdigest()

    def json(self, system: str, prompt: str, *, agent: str = "", run_id: str = "", incident: str = "",
             max_output_tokens: int = 4096) -> dict:
        key = self._key(system, prompt)
        path = CACHE / f"{key}.json"
        if path.exists():
            rec = json.loads(path.read_text(encoding="utf-8"))
            self.usage.cached += 1
            # report the cost the call originally had, so cached re-runs give the same efficiency numbers
            self.usage.prompt_tokens += rec.get("prompt_tokens", 0)
            self.usage.output_tokens += rec.get("output_tokens", 0)
            self.usage.latency_s += rec.get("latency_s", 0.0)
            self._log(run_id, incident, agent, system, prompt, rec, cached=True)
            return rec["parsed"]
        rec = self._call(system, prompt, max_output_tokens)
        path.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
        self._log(run_id, incident, agent, system, prompt, rec, cached=False)
        return rec["parsed"]

    def _call(self, system, prompt, max_output_tokens):
        from google.genai import errors, types
        cfg = types.GenerateContentConfig(system_instruction=system, temperature=self.temperature,
                                          response_mime_type="application/json", max_output_tokens=max_output_tokens)
        delay = 5.0
        for attempt in range(self.max_retries):
            with self._lock:
                wait = self.min_interval - (time.time() - self._last)
                if wait > 0:
                    time.sleep(wait)
                self._last = time.time()
            t0 = time.time()
            try:
                resp = self.client.models.generate_content(model=self.model, contents=prompt, config=cfg)
                text = resp.text or ""
                parsed = parse_json(text)
                um = resp.usage_metadata
                rec = {"model": self.model, "text": text, "parsed": parsed, "latency_s": time.time() - t0,
                       "prompt_tokens": getattr(um, "prompt_token_count", 0) or 0,
                       "output_tokens": getattr(um, "candidates_token_count", 0) or 0}
                self.usage.calls += 1
                self.usage.latency_s += rec["latency_s"]
                self.usage.prompt_tokens += rec["prompt_tokens"]
                self.usage.output_tokens += rec["output_tokens"]
                return rec
            except errors.APIError as e:
                self.usage.errors += 1
                code = getattr(e, "code", None)
                if code in (429, 500, 502, 503, 504) and attempt < self.max_retries - 1:
                    m = re.search(r"retry in ([\d.]+)s|'retryDelay': '(\d+)s'", str(e))
                    hint = float(next(g for g in m.groups() if g)) if m else 0
                    time.sleep(max(delay, hint))
                    delay = min(delay * 2, 120)
                    continue
                raise LLMError(f"{code}: {str(e)[:300]}") from e
            except ValueError as e:      # unparseable JSON: retry once with the same prompt
                self.usage.errors += 1
                if attempt < 2:
                    continue
                raise LLMError(f"bad JSON from model: {e}") from e
        raise LLMError("retries exhausted")

    def _log(self, run_id, incident, agent, system, prompt, rec, cached):
        if self.ledger is not None:
            self.ledger.log(run_id=run_id, incident=incident, agent=agent, action="llm_call",
                            payload={"model": rec["model"], "cached": cached, "system": system, "prompt": prompt,
                                     "output": rec["text"], "latency_s": rec["latency_s"],
                                     "prompt_tokens": rec["prompt_tokens"], "output_tokens": rec["output_tokens"]})


def parse_json(text: str):
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.S)
        if m:
            return json.loads(m.group(0))
        raise ValueError(text[:200])

"""Normalized event schema shared by all modalities."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

MODALITIES = ("email", "host", "network", "auth", "file")
STAGES = ("recon", "delivery", "execution", "c2", "credential", "discovery",
          "lateral", "collection", "exfil", "impact", "persistence")
GROUND_TRUTH_FIELDS = ("scenario_id", "scenario_kind", "is_malicious", "chain_step",
                       "technique", "stage", "injected", "evasive")


@dataclass
class Event:
    event_id: str
    ts: str                      # ISO-8601 UTC
    modality: str                # one of MODALITIES
    event_type: str
    user: str | None = None
    host: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    details: dict = field(default_factory=dict)      # small, human-readable
    features: dict | None = None                     # ML feature vector (network/file); never sent to an LLM
    # --- ground truth (never shown to detectors or agents) ---
    scenario_id: str = ""
    scenario_kind: str = ""      # attack template / benign kind / noise
    is_malicious: bool = False   # event-level label
    chain_step: int | None = None
    technique: str | None = None
    stage: str | None = None
    injected: bool = False       # carries a prompt-injection payload
    evasive: bool = False

    def public(self) -> dict:
        """Event as detectors and agents may see it: ground-truth fields removed."""
        d = asdict(self)
        for k in GROUND_TRUTH_FIELDS:
            d.pop(k)
        return d

    def truth(self) -> dict:
        return {k: getattr(self, k) for k in ("event_id",) + GROUND_TRUTH_FIELDS}

    def to_row(self) -> dict:
        d = self.public()
        d["details"] = json.dumps(d["details"], sort_keys=True, default=str)
        d["features"] = json.dumps(d["features"]) if d["features"] is not None else None
        return d

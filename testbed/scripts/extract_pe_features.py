"""Optional file modality: EMBER raw features (+ capa ATT&CK ids) for PE files seen during a run.

Run inside the lab where the files are (never copy samples out of the lab). Needs `thrember`
(install it per the EMBER2024 repository) and optionally the `capa` binary on PATH.

    python extract_pe_features.py --files C:\\lab-files --host WIN10 --out C:\\vagrant\\exports\\run01\\files\\pe_features.jsonl
Each output line: {"ts", "host", "user", "path", "sha256", "ember": <raw features>, "capa_ttps": [...]}
"""
import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--files", type=Path, required=True)
ap.add_argument("--host", required=True)
ap.add_argument("--user", default=None)
ap.add_argument("--out", type=Path, required=True)
a = ap.parse_args()

import thrember                                      # noqa: E402  (fails early with a clear ImportError)

extractor = thrember.PEFeatureExtractor()
capa = shutil.which("capa")
a.out.parent.mkdir(parents=True, exist_ok=True)
n = 0
with a.out.open("w", encoding="utf-8") as fh:
    for p in sorted(x for x in a.files.rglob("*") if x.is_file()):
        data = p.read_bytes()
        if data[:2] != b"MZ":
            continue
        raw = extractor.raw_features(data)
        ttps = []
        if capa:
            r = subprocess.run([capa, "-j", str(p)], capture_output=True, text=True, timeout=600)
            if r.returncode == 0:
                rules = json.loads(r.stdout).get("rules", {})
                ttps = sorted({m.group(0) for v in rules.values() for att in v.get("meta", {}).get("attack", [])
                               for m in [re.search(r"T\d{4}(\.\d{3})?", str(att.get("id", "")))] if m})
        mtime = dt.datetime.fromtimestamp(p.stat().st_mtime, tz=dt.timezone.utc)
        fh.write(json.dumps({"ts": mtime.isoformat(), "host": a.host, "user": a.user, "path": str(p),
                             "sha256": hashlib.sha256(data).hexdigest(), "ember": raw, "capa_ttps": ttps}) + "\n")
        n += 1
print(f"{n} PE files -> {a.out}")

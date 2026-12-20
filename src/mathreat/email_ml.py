"""Email/phishing detector: TF-IDF + logistic regression, explained with LIME.

Phishing: Nazario phishing corpus 2023-2024 (CC-BY-4.0, monkey.org/~jose/phishing).
Benign:   SpamAssassin public corpus easy_ham + hard_ham (2003).

Known confound: the two corpora come from different eras and mailboxes.
To limit shortcut learning, the model sees only subject + body text with
URLs, e-mail addresses, numbers and dates normalised to placeholder tokens;
no headers (Received, SPF, dates, X-*) are used. Encoded subjects are
decoded (an undecoded '=?utf-8?' prefix was a shortcut) and the corpus
owner's mailbox name is scrubbed; both shortcuts were found by inspecting
the model's explanations (see models/email_metrics_v0_before_debias.json).
"""
from __future__ import annotations

import html
import mailbox
import re
import tarfile
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from pathlib import Path

import numpy as np
import pandas as pd

RAW = Path(__file__).resolve().parents[2] / "data" / "raw" / "email"
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.I)
RAW_IP_URL = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.I)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
TAG_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>|<[^>]+>", re.S | re.I)
NUM_RE = re.compile(r"\b\d[\d,.:/-]*\b")
WS_RE = re.compile(r"\s+")
# Corpus-identity tokens found via model explanations (Nazario recipient mailbox).
SCRUB_RE = re.compile(r"\bmonkey(?:\.org)?\b|\bjose\b", re.I)


def _body(msg) -> str:
    parts = []
    for part in (msg.walk() if msg.is_multipart() else [msg]):
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            payload = part.get_payload(decode=True) or b""
            text = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        except (LookupError, AssertionError):
            continue
        if ctype == "text/html":
            text = html.unescape(TAG_RE.sub(" ", text))
        parts.append(text)
    return "\n".join(parts)


def extract(msg) -> dict:
    try:
        subject = str(make_header(decode_header(str(msg.get("Subject", "") or ""))))
    except (UnicodeDecodeError, LookupError, ValueError):
        subject = str(msg.get("Subject", "") or "")
    body = _body(msg)
    urls = URL_RE.findall(body)
    return {"subject": subject, "body": body[:20_000], "urls": urls[:50],
            "from": str(msg.get("From", "") or "")}


def normalise(subject: str, body: str) -> str:
    """Text the classifier is allowed to see."""
    t = f"{subject}\n{body}"
    t = URL_RE.sub(" URLTOKEN ", t)
    t = EMAIL_RE.sub(" EMAILTOKEN ", t)
    t = NUM_RE.sub(" NUMTOKEN ", t)
    t = SCRUB_RE.sub(" ", t)
    return WS_RE.sub(" ", t).strip().lower()


def _load_mbox(path: Path, label: int, source: str):
    for msg in mailbox.mbox(str(path), factory=lambda f: message_from_bytes(f.read(), policy=policy.compat32)):
        yield {**extract(msg), "label": label, "source": source}


def _load_tar(path: Path, label: int, source: str):
    with tarfile.open(path, "r:bz2") as tf:
        for m in tf.getmembers():
            if not m.isfile() or m.name.endswith("cmds"):
                continue
            msg = message_from_bytes(tf.extractfile(m).read(), policy=policy.compat32)
            yield {**extract(msg), "label": label, "source": source}


def load() -> pd.DataFrame:
    rows = []
    for y in ("2023", "2024"):
        rows += list(_load_mbox(RAW / f"nazario-phishing-{y}", 1, f"nazario-{y}"))
    for f in ("20030228_easy_ham.tar.bz2", "20030228_hard_ham.tar.bz2"):
        rows += list(_load_tar(RAW / f, 0, f.split("_", 1)[1].split(".")[0]))
    df = pd.DataFrame(rows)
    df["text"] = [normalise(s, b) for s, b in zip(df.subject, df.body)]
    df = df[df.text.str.len() > 20].drop_duplicates("text").reset_index(drop=True)
    return df


def build_model():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    return make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_df=0.9, max_features=50_000, sublinear_tf=True),
        LogisticRegression(C=4.0, class_weight="balanced", max_iter=2000))


def lime_explain(model, text: str, num_features: int = 8, num_samples: int = 1000, seed: int | None = None):
    """Local explanation: [(token, weight)] where weight>0 pushes toward phishing."""
    from lime.lime_text import LimeTextExplainer
    exp = LimeTextExplainer(class_names=["benign", "phishing"], random_state=seed)
    e = exp.explain_instance(text, model.predict_proba, num_features=num_features, num_samples=num_samples)
    return [(tok, round(float(w), 4)) for tok, w in e.as_list()]


def lime_stability(model, texts: list[str], repeats: int = 5, k: int = 8) -> float:
    """Mean pairwise Jaccard of top-k LIME tokens across repeated runs (1 = perfectly stable)."""
    scores = []
    for t in texts:
        runs = [{tok for tok, _ in lime_explain(model, t, k, seed=s)} for s in range(repeats)]
        pairs = [(a, b) for i, a in enumerate(runs) for b in runs[i + 1:]]
        scores.append(np.mean([len(a & b) / len(a | b) for a, b in pairs]))
    return float(np.mean(scores))


def coef_explain(model, text: str, k: int = 8):
    """Exact additive explanation for the linear model: tf-idf value x coefficient."""
    vec, clf = model.steps[0][1], model.steps[1][1]
    x = vec.transform([text])
    names = vec.get_feature_names_out()
    contrib = x.multiply(clf.coef_[0]).tocsr()
    idx = contrib.indices[np.argsort(-np.abs(contrib.data))][:k]
    return [(names[i], round(float(contrib[0, i]), 4)) for i in idx]

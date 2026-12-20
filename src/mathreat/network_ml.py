"""ML network detector on CIC-IDS2017 flow features: XGBoost + SHAP.

Subset used: Tuesday (FTP/SSH brute force), Friday morning (Bot),
Friday afternoon (PortScan) from the MachineLearningCSV files.
Cite: Sharafaldin, Lashkari, Ghorbani, ICISSP 2018.
"""
from pathlib import Path
import numpy as np
import pandas as pd

RAW = Path(__file__).resolve().parents[2] / "data" / "raw" / "cicids2017"
FILES = ["Tuesday-WorkingHours.pcap_ISCX.csv",
         "Friday-WorkingHours-Morning.pcap_ISCX.csv",
         "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"]
# Destination Port lets the model shortcut (FTP-Patator == port 21, etc.),
# so it is dropped to force learning from flow behaviour.
DROP = ["Destination Port"]
CAP = {"BENIGN": 150_000}      # per-class cap; others capped at DEFAULT_CAP
DEFAULT_CAP = 40_000


def load(seed: int = 0) -> tuple[pd.DataFrame, pd.Series]:
    df = pd.concat([pd.read_csv(RAW / f, low_memory=False) for f in FILES], ignore_index=True)
    df.columns = df.columns.str.strip()
    df = df.drop(columns=DROP).replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    df = pd.concat([g.sample(min(len(g), CAP.get(lbl, DEFAULT_CAP)), random_state=seed)
                    for lbl, g in df.groupby("Label")])
    y = df.pop("Label")
    return df.astype("float32"), y

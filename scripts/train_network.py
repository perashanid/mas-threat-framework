"""Train + evaluate the CIC-IDS2017 network detector, save model and SHAP summary."""
import sys, json, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import joblib, numpy as np, shap
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier
from mathreat.network_ml import load

X, y = load()
print("class counts after dedup + stratified capping:\n", y.value_counts().to_string())
enc = LabelEncoder().fit(y)
Xtr, Xte, ytr, yte = train_test_split(X, enc.transform(y), test_size=0.3, stratify=y, random_state=0)

model = XGBClassifier(n_estimators=200, max_depth=8, learning_rate=0.1, tree_method="hist", n_jobs=-1, random_state=0)
model.fit(Xtr, ytr)
pred = model.predict(Xte)

names = list(enc.classes_)
rep = classification_report(yte, pred, target_names=names, digits=4, output_dict=True)
print(classification_report(yte, pred, target_names=names, digits=4))
benign = names.index("BENIGN")
tn = ((yte == benign) & (pred == benign)).sum(); fp = ((yte == benign) & (pred != benign)).sum()
fn = ((yte != benign) & (pred == benign)).sum(); tp = ((yte != benign) & (pred != benign)).sum()
binary = {"precision": tp / (tp + fp), "recall": tp / (tp + fn), "fpr": fp / (fp + tn)}
binary["f1"] = 2 * binary["precision"] * binary["recall"] / (binary["precision"] + binary["recall"])
print("binary attack-vs-benign:", {k: round(float(v), 4) for k, v in binary.items()})
print("confusion matrix (rows=true):", names, "\n", confusion_matrix(yte, pred))

# SHAP: global importance on a test sample
sample = Xte.sample(2000, random_state=0)
sv = shap.TreeExplainer(model).shap_values(sample)     # (n, features, classes) in recent shap
sv = np.asarray(sv)
if sv.ndim == 3 and sv.shape[0] == len(names):          # older shap: (classes, n, features)
    sv = sv.transpose(1, 2, 0)
global_imp = np.abs(sv).mean(axis=(0, 2))
top = sorted(zip(X.columns, global_imp.tolist()), key=lambda t: -t[1])[:15]
print("top SHAP features:"); [print(f"  {f:35} {v:.4f}") for f, v in top]

out = ROOT / "models"; out.mkdir(exist_ok=True)
joblib.dump({"model": model, "encoder": enc, "features": list(X.columns)}, out / "network_xgb.joblib")
(out / "network_metrics.json").write_text(json.dumps(
    {"per_class": rep, "binary": {k: float(v) for k, v in binary.items()},
     "shap_top15": top, "n_train": len(Xtr), "n_test": len(Xte)}, indent=1))
pool = Xte.copy(); pool["Label"] = enc.inverse_transform(yte)
(ROOT / "data" / "processed").mkdir(parents=True, exist_ok=True)
pool.to_pickle(ROOT / "data" / "processed" / "cic_test_pool.pkl")
print("saved ->", out)

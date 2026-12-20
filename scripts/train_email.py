"""Train + evaluate the phishing detector; save model, metrics, LIME stability, test pool."""
import sys, json, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import joblib, numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from mathreat.email_ml import load, build_model, lime_explain, lime_stability, coef_explain

df = load()
print(df.groupby(["source", "label"]).size().to_string())
tr, te = train_test_split(df, test_size=0.3, stratify=df.label, random_state=0)
model = build_model().fit(tr.text, tr.label)
p = model.predict_proba(te.text)[:, 1]
pred = (p >= 0.5).astype(int)
print(classification_report(te.label, pred, target_names=["benign", "phishing"], digits=4))
cm = confusion_matrix(te.label, pred); tn, fp, fn, tp = cm.ravel()
metrics = {"precision": tp / (tp + fp), "recall": tp / (tp + fn), "fpr": fp / (fp + tn),
           "roc_auc": roc_auc_score(te.label, p)}
metrics["f1"] = 2 * metrics["precision"] * metrics["recall"] / (metrics["precision"] + metrics["recall"])
print({k: round(float(v), 4) for k, v in metrics.items()}, "\nconfusion:\n", cm)

vec, clf = model.steps[0][1], model.steps[1][1]
names = vec.get_feature_names_out(); order = np.argsort(clf.coef_[0])
top_phish = [(names[i], round(float(clf.coef_[0][i]), 3)) for i in order[::-1][:20]]
top_benign = [(names[i], round(float(clf.coef_[0][i]), 3)) for i in order[:20]]
print("top phishing tokens:", top_phish[:12]); print("top benign tokens:", top_benign[:12])

sample = te[te.label == 1].text.sample(15, random_state=0).tolist() + te[te.label == 0].text.sample(15, random_state=0).tolist()
stab = lime_stability(model, sample, repeats=5, k=8)
ex = sample[0]
lime_vs_coef = {"lime": lime_explain(model, ex, seed=0), "coef": coef_explain(model, ex)}
print(f"LIME top-8 stability (mean pairwise Jaccard, 30 emails x 5 runs): {stab:.3f}")

out = ROOT / "models"; out.mkdir(exist_ok=True)
joblib.dump(model, out / "email_tfidf_lr.joblib")
(out / "email_metrics.json").write_text(json.dumps({
    "binary": {k: float(v) for k, v in metrics.items()}, "confusion": cm.tolist(),
    "n_train": len(tr), "n_test": len(te), "lime_stability_jaccard_top8": stab,
    "top_phishing_tokens": top_phish, "top_benign_tokens": top_benign, "example": lime_vs_coef}, indent=1))
pool = ROOT / "data" / "processed"; pool.mkdir(parents=True, exist_ok=True)
te[["subject", "body", "urls", "from", "label", "source"]].to_pickle(pool / "email_test_pool.pkl")
print("saved")

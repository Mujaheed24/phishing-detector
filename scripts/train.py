"""Train and evaluate the phishing URL model. Reproducible: fixed seeds.

    python scripts/train.py --data urldata.csv --tranco top-1m.csv

Evaluation design
  * Split is grouped by registrable domain: no site is in both train and test.
  * Tranco ranks 1-1000 are a HELD-OUT false-positive test set (never trained
    on; any dataset rows from those domains are removed from training too).
  * Tranco ranks 1001-61000 are added as extra legitimate examples because the
    original dataset has almost no short homepage-style URLs.
  * The decision threshold is picked on a validation split, not on test data.
"""
import argparse, hashlib, json, os, sys, time, warnings
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import numpy as np, pandas as pd, joblib
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import GroupShuffleSplit, GroupKFold
from sklearn.metrics import (precision_recall_fscore_support, roc_auc_score,
    confusion_matrix, ConfusionMatrixDisplay, RocCurveDisplay, accuracy_score)
from phishing_detector.features import FEATURE_ORDER, features_vector, group_key
warnings.filterwarnings("ignore")
SEED = 42

ap = argparse.ArgumentParser()
ap.add_argument("--data", default="urldata.csv")
ap.add_argument("--tranco", required=True)
ap.add_argument("--out", default="results")
ap.add_argument("--model-out", default="model/phishing_model.joblib")
ap.add_argument("--trees", type=int, default=100)
ap.add_argument("--leaf", type=int, default=20, help="min_samples_leaf; larger = smaller model file")
ap.add_argument("--max-fpr", type=float, default=0.02, help="target false-positive rate on validation legit URLs")
a = ap.parse_args()
os.makedirs(a.out, exist_ok=True); os.makedirs(os.path.dirname(a.model_out), exist_ok=True)

# ---------- data
df = pd.read_csv(a.data).rename(columns={"type": "label"})[["url", "label"]].drop_duplicates("url")
df["y"] = (df.label == "phishing").astype(int); df["src"] = "urldata"
tr_all = pd.read_csv(a.tranco, header=None, names=["rank", "domain"])
heldout = tr_all[tr_all["rank"] <= 1000].copy()
extra = tr_all[(tr_all["rank"] > 1000) & (tr_all["rank"] <= 61000)].copy()
# Popular sites also have sign-in/account pages; without these the model learns
# "keyword in URL => phishing". Test paths below (/login, search URL) are NOT used here.
AUG_PATHS = ["/", "/", "/", "/signin", "/sign-in", "/account/settings", "/help/contact", "/about", "/pricing", "/verify-email", "/secure/account", "/update-profile"]
rng = np.random.RandomState(SEED)
extra = pd.DataFrame({"url": ["https://" + d + AUG_PATHS[rng.randint(len(AUG_PATHS))] for d in extra.domain],
                      "label": "legitimate", "y": 0, "src": "tranco"})
heldout_domains = set(heldout.domain)
df["g"] = df.url.map(group_key); extra["g"] = extra.url.map(group_key)
held_groups = {group_key("https://" + d + "/") for d in heldout_domains}
n0 = len(df); df = df[~df.g.isin(held_groups)]; extra = extra[~extra.g.isin(held_groups)]
print(f"removed {n0-len(df)} dataset rows from held-out Tranco top-1000 domains")
data = pd.concat([df, extra], ignore_index=True)
print("rows:", len(data), data.groupby(["src", "label"]).size().to_dict())
X = np.array([features_vector(u) for u in data.url]); y = data.y.values; g = data.g.values

# ---------- grouped split: train / test, then val carved from train
tr, te = next(GroupShuffleSplit(1, test_size=0.2, random_state=SEED).split(X, y, g))
tr2, va = next(GroupShuffleSplit(1, test_size=0.15, random_state=SEED).split(X[tr], y[tr], g[tr]))
tr2, va = tr[tr2], tr[va]
assert not (set(g[tr]) & set(g[te])), "group leakage"

def rf(): return RandomForestClassifier(a.trees, min_samples_leaf=a.leaf, random_state=SEED, n_jobs=-1)
models = {
    "RandomForest": rf(),
    "LogisticRegression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)),
    "GradientBoosting": HistGradientBoostingClassifier(random_state=SEED),
}
def prf(yt, p):
    P, R, F, _ = precision_recall_fscore_support(yt, p, average="binary", zero_division=0)
    return dict(accuracy=accuracy_score(yt, p), precision=P, recall=R, f1=F)

comparison = {}
for name, m in models.items():
    m.fit(X[tr], y[tr]); pr = m.predict_proba(X[te])[:, 1]
    comparison[name] = {**prf(y[te], pr >= .5), "roc_auc": roc_auc_score(y[te], pr)}
    print(name, {k: round(v, 4) for k, v in comparison[name].items()}, flush=True)

# ---------- final model: RandomForest. Threshold picked on validation set.
final = rf().fit(X[tr2], y[tr2]); pv = final.predict_proba(X[va])[:, 1]
legit_v = np.sort(pv[y[va] == 0])
thr = float(np.quantile(legit_v, 1 - a.max_fpr))   # FPR on val legit ~= max_fpr
print(f"threshold {thr:.3f} chosen on validation for FPR<={a.max_fpr}")
final = rf().fit(X[tr], y[tr])           # refit on full train with chosen threshold
pt = final.predict_proba(X[te])[:, 1]; pred = (pt >= thr).astype(int)
test = {**prf(y[te], pred), "roc_auc": roc_auc_score(y[te], pt),
        "false_positive_rate": float(((pred == 1) & (y[te] == 0)).sum() / (y[te] == 0).sum())}
# per-source breakdown
src = data.src.values[te]
for s in ("urldata", "tranco"):
    mk = src == s
    if (y[te][mk] == 0).any():
        test[f"fpr_{s}_legit"] = float(((pred[mk] == 1) & (y[te][mk] == 0)).sum() / (y[te][mk] == 0).sum())
print("TEST", {k: round(v, 4) for k, v in test.items()})

# ---------- held-out top-1000 false-positive test
def fpr_for(urls):
    Xh = np.array([features_vector(u) for u in urls]); return float((final.predict_proba(Xh)[:, 1] >= thr).mean())
hp = ["https://" + d + "/" for d in heldout.domain]
hq = ["https://" + d + "/login" for d in heldout.domain]
hs = ["https://" + d + "/search?q=hello&page=2" for d in heldout.domain]
heldout_res = {"n": len(hp), "fpr_homepage": fpr_for(hp), "fpr_login_path": fpr_for(hq), "fpr_search_url": fpr_for(hs)}
print("HELD-OUT Tranco top-1000:", heldout_res)
# same test for naive 0.5 threshold, for the README trade-off table
Xh = np.array([features_vector(u) for u in hp]); ph = final.predict_proba(Xh)[:, 1]
heldout_res["fpr_homepage_at_0.5"] = float((ph >= .5).mean())

# ---------- 5-fold grouped CV (stability), threshold fixed
cv = {k: [] for k in ("accuracy", "precision", "recall", "f1")}
for f_tr, f_te in GroupKFold(5).split(X, y, g):
    m = rf().fit(X[f_tr], y[f_tr]); r = prf(y[f_te], (m.predict_proba(X[f_te])[:, 1] >= thr).astype(int))
    for k in cv: cv[k].append(r[k])
cv_summary = {k: {"mean": float(np.mean(v)), "std": float(np.std(v))} for k, v in cv.items()}
print("CV", {k: (round(v["mean"], 4), round(v["std"], 4)) for k, v in cv_summary.items()})

# ---------- artefacts
imp = pd.Series(final.feature_importances_, index=FEATURE_ORDER).sort_values(ascending=False)
ConfusionMatrixDisplay(confusion_matrix(y[te], pred), display_labels=["legitimate", "phishing"]).plot(cmap="Blues", values_format="d")
plt.title("Confusion matrix (grouped test set)"); plt.tight_layout(); plt.savefig(f"{a.out}/confusion_matrix.png", dpi=150); plt.close()
RocCurveDisplay.from_predictions(y[te], pt, name="RandomForest")
plt.title("ROC curve (grouped test set)"); plt.tight_layout(); plt.savefig(f"{a.out}/roc_curve.png", dpi=150); plt.close()
imp.sort_values().plot.barh(figsize=(6, 5)); plt.title("Feature importance"); plt.tight_layout(); plt.savefig(f"{a.out}/feature_importance.png", dpi=150); plt.close()

joblib.dump(final, a.model_out, compress=3)
sha = hashlib.sha256(open(a.model_out, "rb").read()).hexdigest()
import sklearn
meta = dict(threshold=thr, feature_order=FEATURE_ORDER, sklearn_version=sklearn.__version__, model_sha256=sha)
json.dump(meta, open(os.path.join(os.path.dirname(a.model_out), "model_meta.json"), "w"), indent=2)
json.dump(dict(dataset=dict(rows=int(len(data)), train=int(len(tr)), test=int(len(te)),
    phishing=int(y.sum()), legitimate=int((1 - y).sum()), tranco_extra_rows=int(len(extra)), split="GroupShuffleSplit by registrable domain, 80/20, seed 42"),
    model_comparison=comparison, final_model_test=test, heldout_tranco_top1000=heldout_res,
    cross_validation_grouped_5fold=cv_summary, feature_importance=imp.round(4).to_dict(), threshold=thr),
    open(f"{a.out}/metrics.json", "w"), indent=2)
print("model sha256", sha, "size", os.path.getsize(a.model_out))
print(imp.round(3).to_string())

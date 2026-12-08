"""
train_detector.py
----------------------------------------------------------------------------
PrivGate secret detector: train, compare, evaluate and export.

  .venv/bin/python tools/ml/train_detector.py            (or: make ml-train)

1. Generates synthetic (key, value, label) samples (gen_data.py). Training
   uses only the NON-held-out families (seed 1); the test set (seed 2) has
   every family, so held-out families measure generalisation.
2. Features: features.py (the twin of common/pg_ml.c).
3. Trains logistic regression (standardization folded into the weights), a
   depth-limited decision tree and a small gradient-boosting model, plus an
   entropy-only baseline, and compares them on the held-out families.
4. Exports the logistic regression (the shipped model):
     tools/ml/model.json       weights + bias + feature names
     common/pg_model_gen.c/.h  the same numbers as C literals
5. Writes results/ml/metrics.json, per_family.csv, thresholds.csv,
   false_positives.csv (decoy values only; secrets are never written).

Seeded and reproducible: the same command gives the same files.
----------------------------------------------------------------------------
"""
import csv
import json
import math
import os
import sys
import time

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.tree import DecisionTreeClassifier

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import features as F   # noqa: E402
import gen_data as G   # noqa: E402

MODEL_VERSION = "logreg-v1"
N_TRAIN = 3000          # per training family
N_TEST = 1500           # per family (all families)
SEED_TRAIN, SEED_TEST = 1, 2
THRESHOLDS = (0.30, 0.50)   # strict, standard (pg_policy.c defaults)
RESULTS = os.path.join(ROOT, "results", "ml")


def featurize(samples):
    """Keep the samples pg_ml_should_score() accepts; return X, y, meta."""
    X, y, fam, keep, dropped = [], [], [], [], {}
    for s in samples:
        name, key, value, label = s
        if not F.should_score(value):
            dropped[name] = dropped.get(name, 0) + 1
            continue
        X.append(F.features(key, value))
        y.append(label)
        fam.append(name)
        keep.append(s)
    return np.array(X, dtype=np.float64), np.array(y), np.array(fam), keep, dropped


def fold_logreg(clf, mu, sd):
    """w' = w / sd, b' = b - sum(w * mu / sd): model works on raw features."""
    w = clf.coef_[0] / sd
    b = float(clf.intercept_[0] - np.sum(clf.coef_[0] * mu / sd))
    return [float(x) for x in w], b


def rates(y, p, t):
    """precision, recall, FPR and counts at threshold t."""
    pred = p >= t
    tp = int(np.sum(pred & (y == 1)))
    fp = int(np.sum(pred & (y == 0)))
    fn = int(np.sum(~pred & (y == 1)))
    tn = int(np.sum(~pred & (y == 0)))
    return {"threshold": t, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "fpr": fp / (fp + tn) if fp + tn else None}


def summarize(y, p, fam, heldout):
    """Overall / in-distribution / held-out (dev, final, both) metrics."""
    out = {}
    held = np.isin(fam, heldout)
    final = np.isin(fam, G.FINAL_HELDOUT)
    groups = [("all", np.ones_like(held)), ("in_distribution", ~held),
              ("heldout", held), ("heldout_dev", held & ~final)]
    if final.any():
        groups.append(("heldout_final", final))
    for name, mask in groups:
        ys, ps = y[mask], p[mask]
        out[name] = {"n": int(mask.sum()),
                     "auc": float(roc_auc_score(ys, ps)) if len(set(ys)) > 1 else None,
                     "at": [rates(ys, ps, t) for t in THRESHOLDS]}
    # held-out positives vs ALL test negatives, and vice versa
    pos_h = held & (y == 1)
    neg_h = held & (y == 0)
    out["heldout_pos_vs_all_neg"] = [rates(y[pos_h | (y == 0)], p[pos_h | (y == 0)], t)
                                     for t in THRESHOLDS]
    out["heldout_neg_vs_all_pos"] = [rates(y[neg_h | (y == 1)], p[neg_h | (y == 1)], t)
                                     for t in THRESHOLDS]
    return out


def per_family(y, p, fam, dropped, n_gen):
    rows = []
    for name in G.FAMILIES:
        label, _, held = G.FAMILIES[name]
        m = fam == name
        if not m.any():
            continue
        ps = p[m]
        row = {"family": name, "label": label, "heldout": ("final" if name in G.FINAL_HELDOUT else "dev") if held else "",
               "metric": "recall" if label == 1 else "fpr",
               "generated": n_gen, "scored": int(m.sum()),
               "prefiltered": dropped.get(name, 0),
               "mean_p": round(float(ps.mean()), 4) if len(ps) else None}
        for t in THRESHOLDS:
            hit = float(np.mean(ps >= t)) if len(ps) else 0.0
            # pre-filtered values are never masked: they count as misses
            # (positives) or correct passes (negatives)
            hit_all = float(np.sum(ps >= t)) / n_gen
            row["rate@%.2f" % t] = round(hit_all, 4)
            row["rate_scored@%.2f" % t] = round(hit, 4)
        rows.append(row)
    return rows


def c_double(x):
    """Shortest round-trip literal (exact in C, as in json)."""
    r = repr(float(x))
    return r if ("e" in r or "." in r or "inf" in r) else r + ".0"


def export(weights, bias, mu_note):
    name = "%s (%d features)" % (MODEL_VERSION, len(weights))
    model = {"model": name, "type": "logistic_regression",
             "feature_names": F.FEATURE_NAMES, "weights": weights, "bias": bias,
             "clamp_z": 60.0, "max_value_len": F.MAX_VALUE_LEN,
             "min_value_len": F.MIN_VALUE_LEN, "note": mu_note}
    with open(os.path.join(HERE, "model.json"), "w") as fh:
        json.dump(model, fh, indent=1)
        fh.write("\n")
    n = len(weights)
    h = """/*
 * pg_model_gen.h  -- GENERATED by tools/ml/train_detector.py, do not edit.
 * ----------------------------------------------------------------------------
 * Exported PrivGate secret-detector model (%s).
 * Used by common/pg_ml.c; the features are defined in pg_ml.c and
 * tools/ml/features.py.
 * ----------------------------------------------------------------------------
 */
#ifndef PG_MODEL_GEN_H
#define PG_MODEL_GEN_H

#define PG_MODEL_GEN_NUM_FEATURES %d

/* Feature names the model was trained with (must equal pg_ml_feature_name). */
extern const char *const pg_model_gen_feature_names[PG_MODEL_GEN_NUM_FEATURES];

/* Probability (0..1) that the value is a secret, from the raw features. */
double pg_model_gen_predict(const double *x);

/* Model identifier, e.g. "logreg-v1 (31 features)". */
const char *pg_model_gen_name(void);

#endif /* PG_MODEL_GEN_H */
""" % (name, n)
    rows = []
    for i in range(n):
        rows.append("    %-24s /* %2d %s */" % (c_double(weights[i]) + ",", i,
                                                F.FEATURE_NAMES[i]))
    names = ",\n".join('    "%s"' % s for s in F.FEATURE_NAMES)
    c = """/*
 * pg_model_gen.c  -- GENERATED by tools/ml/train_detector.py, do not edit.
 * ----------------------------------------------------------------------------
 * PrivGate secret detector: %s.
 * Logistic regression; the training standardization is folded into the
 * weights, so z = bias + sum(w[i] * x[i]) on the RAW features of pg_ml.c,
 * p = 1 / (1 + exp(-z)) with z clamped to [-60, 60]. Same operation order
 * as features.predict() in Python (parity test: tests/test_ml_parity.c).
 * Weights and feature names are published in tools/ml/model.json and
 * docs/ML_MODEL.md.
 * ----------------------------------------------------------------------------
 */
#include <math.h>
#include "pg_model_gen.h"

static const char model_name[] = "%s";

static const double weights[PG_MODEL_GEN_NUM_FEATURES] = {
%s
};

static const double bias = %s;

const char *const pg_model_gen_feature_names[PG_MODEL_GEN_NUM_FEATURES] = {
%s
};

/* Probability from raw features (fixed summation order 0..n-1). */
double pg_model_gen_predict(const double *x)
{
    double z = bias;
    for (int i = 0; i < PG_MODEL_GEN_NUM_FEATURES; i++) {
        z = z + weights[i] * x[i];
    }
    if (z > 60.0) {
        z = 60.0;
    } else if (z < -60.0) {
        z = -60.0;
    }
    return 1.0 / (1.0 + exp(-z));
}

/* Model identifier string. */
const char *pg_model_gen_name(void)
{
    return model_name;
}
""" % (name, name, "\n".join(rows), c_double(bias), names)
    with open(os.path.join(ROOT, "common", "pg_model_gen.h"), "w") as fh:
        fh.write(h)
    with open(os.path.join(ROOT, "common", "pg_model_gen.c"), "w") as fh:
        fh.write(c)
    return name


def write_csv(path, rows):
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    t0 = time.time()
    os.makedirs(RESULTS, exist_ok=True)
    train_fams = [n for n in G.FAMILIES if n not in G.HELDOUT]
    Xtr, ytr, _, _, _ = featurize(G.generate(N_TRAIN, SEED_TRAIN, train_fams))
    final = "--final" in sys.argv
    test_fams = [n for n in G.FAMILIES if final or n not in G.FINAL_HELDOUT]
    test = G.generate(N_TEST, SEED_TEST, test_fams)
    Xte, yte, fte, kept, dropped = featurize(test)
    print("train %d samples (%d families), test %d samples (%d families), "
          "held out: %s" % (len(ytr), len(train_fams), len(yte),
                            len(test_fams), ", ".join(G.HELDOUT)))

    mu = Xtr.mean(axis=0)
    sd = Xtr.std(axis=0)
    sd[sd == 0] = 1.0
    lr = LogisticRegression(C=1.0, max_iter=5000, class_weight="balanced")
    lr.fit((Xtr - mu) / sd, ytr)
    weights, bias = fold_logreg(lr, mu, sd)
    model = {"weights": weights, "bias": bias}

    # Scores of the SHIPPED model, computed exactly as C does.
    p_lr = np.array([F.predict(model, x) for x in Xte])

    tree = DecisionTreeClassifier(max_depth=6, random_state=0,
                                  class_weight="balanced").fit(Xtr, ytr)
    gbm = GradientBoostingClassifier(n_estimators=100, max_depth=3,
                                     random_state=0).fit(Xtr, ytr)
    p_tree = tree.predict_proba(Xte)[:, 1]
    p_gbm = gbm.predict_proba(Xte)[:, 1]
    # entropy-only baseline = the stub pg_ml.c this model replaced
    p_ent = np.array([1.0 / (1.0 + math.exp(-((x[1] - 3.8) * 3.0 +
                                              (0.5 if math.exp(x[0]) - 1 >= 16 else -1.0))))
                      for x in Xte])

    comparison = {}
    for name, p in (("logreg", p_lr), ("tree_depth6", p_tree),
                    ("gbm_100x3", p_gbm), ("entropy_baseline", p_ent)):
        comparison[name] = summarize(yte, p, fte, G.HELDOUT)
        for t in (0, 1):
            h = comparison[name]["heldout_dev"]["at"][t]
            i = comparison[name]["in_distribution"]["at"][t]
            line = ("%-17s @%.2f in-dist P=%.4f R=%.4f FPR=%.4f | dev held-out "
                    "R=%.4f FPR=%.4f" % (name, THRESHOLDS[t], i["precision"],
                                         i["recall"], i["fpr"], h["recall"], h["fpr"]))
            if "heldout_final" in comparison[name]:
                f = comparison[name]["heldout_final"]["at"][t]
                line += " | final held-out R=%.4f FPR=%.4f" % (f["recall"], f["fpr"])
            print(line)

    name = export(weights, bias, "train: %d families x %d (seed %d); test: %d "
                  "families x %d (seed %d)" % (len(train_fams), N_TRAIN,
                                               SEED_TRAIN, len(G.FAMILIES),
                                               N_TEST, SEED_TEST))

    fam_rows = per_family(yte, p_lr, fte, dropped, N_TEST)
    write_csv(os.path.join(RESULTS, "per_family.csv"), fam_rows)

    thr_rows = []
    held = np.isin(fte, G.HELDOUT)
    for t in [x / 20 for x in range(1, 20)]:
        a = rates(yte[~held], p_lr[~held], t)
        b = rates(yte[held], p_lr[held], t)
        thr_rows.append({"threshold": t,
                         "in_dist_precision": round(a["precision"] or 0, 4),
                         "in_dist_recall": round(a["recall"], 4),
                         "in_dist_fpr": round(a["fpr"], 4),
                         "heldout_precision": round(b["precision"] or 0, 4),
                         "heldout_recall": round(b["recall"], 4),
                         "heldout_fpr": round(b["fpr"], 4)})
    write_csv(os.path.join(RESULTS, "thresholds.csv"), thr_rows)

    # Decoy values the model would mask at 0.30 (safe to publish: decoys).
    fps = sorted(((float(p_lr[i]), kept[i]) for i in range(len(kept))
                  if yte[i] == 0 and p_lr[i] >= 0.30), key=lambda r: -r[0])
    with open(os.path.join(RESULTS, "false_positives.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["family", "key", "value", "p"])
        for p, (fam, key, value, _) in fps[:200]:
            w.writerow([fam, (key or b"").decode("latin-1"),
                        value.decode("latin-1"), "%.4f" % p])
    # Missed secrets at 0.50: family, length and score only (no values).
    fns = [(kept[i][0], len(kept[i][2]), float(p_lr[i])) for i in range(len(kept))
           if yte[i] == 1 and p_lr[i] < 0.50]
    with open(os.path.join(RESULTS, "false_negatives.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["family", "value_len", "p"])
        for row in sorted(fns, key=lambda r: (r[0], r[2])):
            w.writerow([row[0], row[1], "%.4f" % row[2]])

    metrics = {"model": name, "heldout_families": G.HELDOUT,
               "final_heldout_families": G.FINAL_HELDOUT,
               "final_run": final,
               "train_families": train_fams,
               "n_train": int(len(ytr)), "n_test": int(len(yte)),
               "thresholds": list(THRESHOLDS),
               "comparison": comparison,
               "weights": dict(zip(F.FEATURE_NAMES, weights)), "bias": bias,
               "seconds": round(time.time() - t0, 1)}
    with open(os.path.join(RESULTS, "metrics.json"), "w") as fh:
        json.dump(metrics, fh, indent=1)
        fh.write("\n")
    print("exported %s -> tools/ml/model.json, common/pg_model_gen.c/.h "
          "(%.1f s)" % (name, time.time() - t0))
    for r in fam_rows:
        print("  %-15s %s %s scored=%4d %s@0.50=%.4f @0.30=%.4f"
              % (r["family"], r["heldout"][:1].upper() or " ", r["label"],
                 r["scored"], r["metric"], r["rate@0.50"], r["rate@0.30"]))


if __name__ == "__main__":
    main()

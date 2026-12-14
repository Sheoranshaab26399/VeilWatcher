"""
scripts/train_models.py
-----------------------
Trains both ML models on the dataset and saves them into data/.

  Random Forest    -> on labelled data (benign + covert), supervised
  Isolation Forest -> on benign rows only, unsupervised (for unseen anomalies)

The train/test split is stratified (both classes appear in the test set in
proportion), and the metrics are printed on the TEST set -- not the training
data. This is important, otherwise the numbers look falsely good.

How to run it (from inside the veilwatcher folder):
    python scripts/generate_dataset.py          # build the dataset first
    python scripts/train_models.py              # then train

Whatever accuracy/precision/recall prints will come from your data. Put those
same numbers in the report -- take a screenshot too.
"""

import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config

try:
    import numpy as np
    from sklearn.metrics import (classification_report, confusion_matrix,
                                 precision_recall_fscore_support, roc_auc_score)
    from sklearn.model_selection import train_test_split
except ImportError:
    sys.exit("Install scikit-learn / numpy first:\n    pip install -r requirements.txt")

from vw.ml_models import save_models, train_isolation_forest, train_random_forest


def load_dataset(path):
    if not os.path.exists(path):
        sys.exit("Dataset not found: %s\nRun first: python scripts/generate_dataset.py"
                 % path)
    X, y = [], []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        missing = [c for c in config.FEATURE_ORDER if c not in reader.fieldnames]
        if missing:
            sys.exit("These columns are missing from the dataset: %s" % missing)
        for row in reader:
            X.append([float(row[c]) for c in config.FEATURE_ORDER])
            y.append(int(row["label"]))
    return np.array(X, dtype=float), np.array(y, dtype=int)


def main():
    ap = argparse.ArgumentParser(description="VeilWatcher model trainer")
    ap.add_argument("--data", default=config.DATASET_PATH)
    ap.add_argument("--test-size", type=float, default=0.25)
    args = ap.parse_args()

    X, y = load_dataset(args.data)
    print("Dataset  : %s" % args.data)
    print("Rows     : %d   features: %d" % (len(X), X.shape[1]))
    print("Labels   : benign(0) = %d, covert(1) = %d" % (int((y == 0).sum()), int((y == 1).sum())))

    if len(set(y)) < 2:
        sys.exit("The dataset needs both classes (0 and 1). Regenerate it with the simulator.")

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=args.test_size, random_state=42, stratify=y)
    print("Split    : train %d, test %d\n" % (len(X_tr), len(X_te)))

    # ---------------- Random Forest ----------------
    print("-" * 62)
    print(" Random Forest (supervised -- known covert patterns)")
    print("-" * 62)
    rf = train_random_forest(X_tr, y_tr)
    y_pred = rf.predict(X_te)

    print(classification_report(y_te, y_pred, target_names=["benign", "covert"], digits=4))
    cm = confusion_matrix(y_te, y_pred)
    print(" Confusion matrix (rows = actual, cols = predicted):")
    print("            pred_benign  pred_covert")
    print("  benign    %11d  %11d" % (cm[0][0], cm[0][1]))
    print("  covert    %11d  %11d" % (cm[1][0], cm[1][1]))

    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    print("\n False positive rate : %.4f" % fpr)
    try:
        proba = rf.predict_proba(X_te)[:, list(rf.classes_).index(1)]
        print(" ROC AUC             : %.4f" % roc_auc_score(y_te, proba))
    except Exception:
        pass

    print("\n Feature importance (which feature helped the most):")
    order = np.argsort(rf.feature_importances_)[::-1]
    for i in order:
        print("   %-16s %.4f" % (config.FEATURE_ORDER[i], rf.feature_importances_[i]))

    # ---------------- Isolation Forest ----------------
    print("\n" + "-" * 62)
    print(" Isolation Forest (unsupervised -- unseen/new anomalies)")
    print("-" * 62)
    X_benign_tr = X_tr[y_tr == 0]
    iforest = train_isolation_forest(X_benign_tr)
    print(" Trained on benign rows only: %d" % len(X_benign_tr))

    # -1 = anomaly, 1 = normal  -> hamare label me 1 = covert
    iso_pred = np.where(iforest.predict(X_te) == -1, 1, 0)
    p, r, f1, _ = precision_recall_fscore_support(
        y_te, iso_pred, average="binary", zero_division=0)
    icm = confusion_matrix(y_te, iso_pred)
    print(" precision %.4f   recall %.4f   f1 %.4f" % (p, r, f1))
    print(" Confusion matrix:")
    print("            pred_normal  pred_anomaly")
    print("  benign    %11d  %12d" % (icm[0][0], icm[0][1]))
    print("  covert    %11d  %12d" % (icm[1][0], icm[1][1]))
    print(" Note: it is normal for its recall to be lower than RF's. Its job is not")
    print("       accuracy, but catching patterns that were never in the training data.")

    # ---------------- save ----------------
    save_models(rf=rf, iforest=iforest)
    print("\n Models saved:")
    print("   %s" % config.RF_MODEL_PATH)
    print("   %s" % config.IF_MODEL_PATH)
    print("\n The detector will now run with both models:")
    print("   python main.py --mode sim --count 300 --reset")


if __name__ == "__main__":
    main()

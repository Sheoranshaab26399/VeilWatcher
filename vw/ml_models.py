"""
ml_models.py  (Phase 4 - ML detection)
--------------------------------------
We use two models, and each has a different job:

  1. Random Forest (supervised)  -> learns "known" covert patterns from labelled
     data. From it we get a probability of whether an event is covert or not.
     We chose Random Forest because it works well on tabular features, needs no
     scaling, and reports feature importance (good to show in the report).

  2. Isolation Forest (unsupervised) -> does not need labels. It trains only on
     "normal" traffic and calls anything that looks different from it an anomaly.
     Its benefit: a new/unseen covert technique that was not in the training data
     at all can still be caught.

Important: sklearn is imported here in a guarded way. If scikit-learn is not
installed or the model file does not exist yet, the detector does not crash --
the ML signals turn off and scorer.py redistributes the weights over the
remaining components. This lets the project run on every machine.
"""

import os

import config

try:
    import joblib
    import numpy as np
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    SKLEARN_OK = True
except ImportError:          # sklearn not installed -> rules + baseline mode
    SKLEARN_OK = False


def features_to_row(feats):
    """Converts the feature dict into a fixed-order list (for the model)."""
    return [float(feats.get(f, 0.0)) for f in config.FEATURE_ORDER]


# ============================================================
#  Training (scripts/train_models.py calls this)
# ============================================================
def train_random_forest(X, y):
    """
    X: list of feature rows, y: list of 0/1 labels.
    class_weight='balanced' because the dataset is imbalanced (covert traffic is rare).
    """
    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X, y)
    return clf


def train_isolation_forest(X_benign):
    """
    We train only on benign rows -- the Isolation Forest has to learn the shape of
    "normal". contamination is kept small because a real capture always has a
    little noise.
    """
    clf = IsolationForest(
        n_estimators=200,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_benign)
    return clf


def save_models(rf=None, iforest=None):
    if rf is not None:
        joblib.dump({"model": rf, "features": config.FEATURE_ORDER}, config.RF_MODEL_PATH)
    if iforest is not None:
        joblib.dump({"model": iforest, "features": config.FEATURE_ORDER}, config.IF_MODEL_PATH)


def _load_bundle(path, name):
    """
    Loads a saved model bundle and checks that the feature order it was trained
    on is still the one in use now.

    This check is essential: the model receives features only as a LIST, not with
    names. If a feature was added or reordered in FEATURE_ORDER after training,
    the model would read the wrong meaning into every column and give useless
    predictions without any error -- which is very hard to spot. So on a mismatch
    we do not load the model at all.

    return: (model, error_string)
    """
    try:
        bundle = joblib.load(path)
    except Exception as e:
        return None, "%s could not be loaded: %s" % (name, e)

    saved = bundle.get("features")
    if saved is not None and list(saved) != list(config.FEATURE_ORDER):
        return None, ("%s was trained on an older feature set (%d features), but "
                      "there are %d now -- run scripts/train_models.py again"
                      % (name, len(saved), len(config.FEATURE_ORDER)))
    return bundle.get("model"), ""


# ============================================================
#  Inference (main.py uses this)
# ============================================================
class MLDetector:
    """
    Loads the trained models and produces an ML signal for every event.
    If anything is missing (sklearn / model file), available() stays False
    and the signals come out as 0.0 -- the pipeline keeps running.
    """

    def __init__(self, verbose=True):
        self.rf = None
        self.iforest = None
        self.reason = ""

        if not SKLEARN_OK:
            self.reason = "scikit-learn is not installed (pip install -r requirements.txt)"
        else:
            if os.path.exists(config.RF_MODEL_PATH):
                self.rf, err = _load_bundle(config.RF_MODEL_PATH, "RF model")
                if err:
                    self.reason = err
                elif self.rf is not None and hasattr(self.rf, "n_jobs"):
                    # Single-row live inference is faster without joblib pool overhead.
                    self.rf.n_jobs = 1
            if os.path.exists(config.IF_MODEL_PATH):
                self.iforest, err = _load_bundle(config.IF_MODEL_PATH, "IsolationForest")
                if err:
                    self.reason = err
                elif self.iforest is not None and hasattr(self.iforest, "n_jobs"):
                    self.iforest.n_jobs = 1
            if self.rf is None and self.iforest is None and not self.reason:
                self.reason = "no model files found (run scripts/train_models.py first)"

        if verbose and not self.available():
            print("[ML] disabled ->", self.reason)
            print("[ML] no problem, detection keeps running on rules + baseline.")

    def available(self):
        return self.rf is not None or self.iforest is not None

    # ---------- Random Forest: probability of being covert ----------
    def rf_signal(self, feats):
        if self.rf is None:
            return 0.0
        row = np.array([features_to_row(feats)], dtype=float)
        try:
            proba = self.rf.predict_proba(row)[0]
            # class 1 = covert; safe fallback if the model only saw one class
            classes = list(self.rf.classes_)
            if 1 in classes:
                return round(float(proba[classes.index(1)]), 4)
            return 0.0
        except Exception:
            return 0.0

    # ---------- Isolation Forest: anomaly signal ----------
    def iforest_signal(self, feats):
        """
        decision_function positive = normal, negative = anomaly.
        We map it into 0..1 so it matches the scorer's other signals.
        """
        if self.iforest is None:
            return 0.0
        row = np.array([features_to_row(feats)], dtype=float)
        try:
            score = float(self.iforest.decision_function(row)[0])
            if score >= 0:
                return 0.0
            return round(min(abs(score) / 0.5, 1.0), 4)   # -0.5 or below = full anomaly
        except Exception:
            return 0.0

    def signals(self, feats):
        """(rf_signal, iforest_signal) together."""
        return self.rf_signal(feats), self.iforest_signal(feats)

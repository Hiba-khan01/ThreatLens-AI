# =========================================
# EMBER MALWARE FILE DETECTION (STABLE FINAL)
# =========================================

import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

# ----------------------------
# CONSTANT
# ----------------------------
N_FEATURES = 2381  # EMBER v2

# ----------------------------
# LOAD FEATURES
# ----------------------------
print("[+] Loading feature matrices...")

X_train_raw = np.memmap("data/X_train.dat", dtype=np.float32, mode="r")
X_test_raw  = np.memmap("data/X_test.dat",  dtype=np.float32, mode="r")

n_train = int(len(X_train_raw) / N_FEATURES)
n_test  = int(len(X_test_raw)  / N_FEATURES)

X_train = X_train_raw.reshape(n_train, N_FEATURES)
X_test  = X_test_raw.reshape(n_test,  N_FEATURES)

print(f"[+] Training samples: {n_train}")
print(f"[+] Testing samples: {n_test}")

# ----------------------------
# LOAD LABELS
# ----------------------------
y_train = np.memmap("data/y_train.dat", dtype=np.int8, mode="r")[:n_train]
y_test  = np.memmap("data/y_test.dat",  dtype=np.int8, mode="r")[:n_test]

# ----------------------------
# REMOVE UNKNOWN LABELS (-1) FROM TRAINING
# ----------------------------
train_mask = y_train != -1
X_train = X_train[train_mask]
y_train = y_train[train_mask]

test_mask = y_test != -1
X_test = X_test[test_mask]
y_test = y_test[test_mask]

print("[+] Unknown labels removed")

# ----------------------------
# TRAIN MODEL
# ----------------------------
print("[+] Training Random Forest (this WILL take time)...")

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=25,
    n_jobs=-1,
    random_state=42,
    class_weight="balanced"
)

model.fit(X_train, y_train)

print("[+] Training completed")

# ----------------------------
# SAVE MODEL (IMPORTANT)
# ----------------------------
joblib.dump(model, "malware_file_detector.pkl")
print("[+] Model saved as malware_file_detector.pkl")

# ----------------------------
# EVALUATION (SAFE METRICS ONLY)
# ----------------------------
y_pred = model.predict(X_test)

print("\nCONFUSION MATRIX:")
print(confusion_matrix(y_test, y_pred))

print("\nCLASSIFICATION REPORT:")
print(classification_report(y_test, y_pred))

import joblib
import numpy as np

# ----------------------------
# LOAD TRAINED MODEL
# ----------------------------
model = joblib.load("malware_file_detector.pkl")

# ----------------------------
# GET FEATURE IMPORTANCE
# ----------------------------
importances = model.feature_importances_

# ----------------------------
# TOP IMPORTANT FEATURES
# ----------------------------
top_indices = np.argsort(importances)[::-1][:10]

print("\n🔍 TOP 10 IMPORTANT FEATURES USED BY THE MODEL:\n")

for rank, idx in enumerate(top_indices, start=1):
    print(f"{rank}. Feature {idx}  → Importance: {importances[idx]:.6f}")

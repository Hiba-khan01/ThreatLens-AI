import joblib
import numpy as np
import sys
import math

# ----------------------------
# LOAD TRAINED MODEL
# ----------------------------
model = joblib.load("malware_file_detector.pkl")

N_FEATURES = 2381

# ----------------------------
# FEATURE EXTRACTION
# ----------------------------
def calculate_entropy(data):
    if len(data) == 0:
        return 0
    freq = np.bincount(data, minlength=256)
    prob = freq / len(data)
    prob = prob[prob > 0]
    return -np.sum(prob * np.log2(prob))

def extract_features(file_path):
    with open(file_path, "rb") as f:
        data = np.frombuffer(f.read(), dtype=np.uint8)

    file_size = len(data)
    entropy = calculate_entropy(data)
    byte_hist = np.bincount(data, minlength=256)

    features = np.zeros(N_FEATURES, dtype=np.float32)

    features[0] = file_size
    features[1] = entropy
    features[2:258] = byte_hist[:256]

    return features.reshape(1, -1)

# ----------------------------
# SCAN FILE
# ----------------------------
def scan_file(file_path):
    features = extract_features(file_path)
    prob = model.predict_proba(features)[0][1]

    if prob > 0.8:
        return "🚨 Malware Detected", prob
    elif prob > 0.4:
        return "⚠️ Suspicious File", prob
    else:
        return "✅ Clean File", prob

# ----------------------------
# MAIN
# ----------------------------
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scan_file.py <file_path>")
        sys.exit(1)

    file_path = sys.argv[1]
    result, confidence = scan_file(file_path)

    print(f"\nResult: {result}")
    print(f"Confidence: {confidence*100:.2f}%")

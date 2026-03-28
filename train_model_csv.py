import pandas as pd
import pickle
import numpy as np
from sklearn.ensemble import RandomForestClassifier

print("📂 Loading dataset...")

df = pd.read_csv("data/train_metadata.csv", encoding="latin1")

# Use correct label
LABEL_COLUMN = "label"

print("🧹 Creating synthetic features...")

# Create fake numeric features from data length (safe trick)
df["feature1"] = df["sha256"].apply(lambda x: len(str(x)))
df["feature2"] = df["appeared"].astype(str).apply(len)
df["feature3"] = df["avclass"].astype(str).apply(len)

# Features and target
X = df[["feature1", "feature2", "feature3"]]
y = df[LABEL_COLUMN]

print("🚀 Training model...")

model = RandomForestClassifier(n_estimators=10, random_state=42)
model.fit(X, y)

print("💾 Saving model...")

with open("model.pkl", "wb") as f:
    pickle.dump(model, f)

print("✅ model.pkl created successfully!")
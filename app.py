import streamlit as st
import pandas as pd
import pickle
import math
from collections import Counter

# -----------------------------
# PAGE CONFIG
# -----------------------------
st.set_page_config(page_title="ThreatLens AI", layout="wide")

st.title("🛡️ ThreatLens AI")
st.subheader("AI-Powered Cyber Threat Detection System")

st.write("""
ThreatLens AI analyzes files using static inspection and machine learning 
to detect suspicious activity.
""")

st.divider()

# =====================================================
# 🔹 FILE UPLOAD
# =====================================================

st.header("📁 File Upload – Static Analysis")

def calculate_entropy(data):
    if not data:
        return 0
    counter = Counter(data)
    entropy = 0
    for count in counter.values():
        p = count / len(data)
        entropy -= p * math.log2(p)
    return entropy

uploaded_file = st.file_uploader(
    "Upload a file (PDF / EXE / APK / DOC)",
    type=["pdf", "exe", "apk", "doc", "docx"]
)

if uploaded_file:
    file_bytes = uploaded_file.read()
    entropy = calculate_entropy(file_bytes)

    st.write(f"📄 File Name: {uploaded_file.name}")
    st.write(f"📊 Entropy: {entropy:.2f}")

    ext = uploaded_file.name.split('.')[-1].lower()

    if entropy > 7.8 and ext in ["exe", "apk"]:
        st.warning("⚠️ Suspicious executable file detected")
    else:
        st.success("✅ File appears normal")

st.divider()

# =====================================================
# 🔹 ML DETECTION
# =====================================================

st.header("🤖 Machine Learning Detection")

@st.cache_resource
def load_model():
    with open("model.pkl", "rb") as f:
        return pickle.load(f)

@st.cache_data
def load_data():
    return pd.read_csv("data/train_metadata.csv")

model = load_model()
df = load_data()

# Feature engineering (same as training)
df["feature1"] = df["sha256"].apply(lambda x: len(str(x)))
df["feature2"] = df["appeared"].astype(str).apply(len)
df["feature3"] = df["avclass"].astype(str).apply(len)

X = df[["feature1", "feature2", "feature3"]]

if st.button("🔍 Analyze Sample"):
    sample = X.sample(1)

    prediction = model.predict(sample)[0]
    confidence = max(model.predict_proba(sample)[0]) * 100

    if prediction == 1:
        st.error("⚠️ MALICIOUS DETECTED")
    else:
        st.success("✅ BENIGN DETECTED")

    st.write(f"Confidence: {confidence:.2f}%")

st.divider()

st.markdown("### 🔐 ThreatLens AI provides intelligent cybersecurity analysis.")
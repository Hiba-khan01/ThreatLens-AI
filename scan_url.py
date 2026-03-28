import sys
import re
from urllib.parse import urlparse

# ----------------------------
# URL FEATURE EXTRACTION
# ----------------------------
def extract_url_features(url):
    parsed = urlparse(url)

    features = {}

    features["length"] = len(url)
    features["num_dots"] = url.count(".")
    features["num_hyphens"] = url.count("-")
    features["num_at"] = url.count("@")
    features["num_slash"] = url.count("//")
    features["uses_https"] = parsed.scheme == "https"

    # Check if IP address is used instead of domain
    features["has_ip"] = bool(
        re.match(r"\d+\.\d+\.\d+\.\d+", parsed.netloc)
    )

    suspicious_keywords = [
        "login", "verify", "secure", "account",
        "update", "bank", "free", "click"
    ]

    features["keyword_hits"] = sum(
        1 for k in suspicious_keywords if k in url.lower()
    )

    return features

# ----------------------------
# DECISION LOGIC
# ----------------------------
def analyze_url(url):
    f = extract_url_features(url)

    score = 0

    if f["length"] > 75:
        score += 1
    if f["num_at"] > 0:
        score += 2
    if f["has_ip"]:
        score += 2
    if f["keyword_hits"] >= 2:
        score += 2
    if not f["uses_https"]:
        score += 1

    # ----------------------------
    # FINAL DECISION
    # ----------------------------
    if score >= 5:
        return "🚨 Malicious URL", score, f
    elif score >= 3:
        return "⚠️ Suspicious URL", score, f
    else:
        return "✅ Safe URL", score, f

# ----------------------------
# MAIN
# ----------------------------
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scan_url.py <url>")
        sys.exit(1)

    url = sys.argv[1]
    result, score, features = analyze_url(url)

    print("\nResult:", result)
    print("Risk Score:", score)
    print("Extracted Features:")
    for k, v in features.items():
        print(f"  {k}: {v}")

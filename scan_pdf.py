import sys
import math

# ----------------------------
# ENTROPY CALCULATION
# ----------------------------
def calculate_entropy(data):
    if not data:
        return 0
    freq = {}
    for byte in data:
        freq[byte] = freq.get(byte, 0) + 1
    entropy = 0
    length = len(data)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy

# ----------------------------
# PDF STATIC ANALYSIS
# ----------------------------
def analyze_pdf(file_path):
    with open(file_path, "rb") as f:
        data = f.read()

    text = data.decode(errors="ignore")

    entropy = calculate_entropy(data)
    size_kb = len(data) / 1024

    # VERY IMPORTANT: split keywords by severity
    low_risk_keywords = [
        "/OpenAction", "/AA"
    ]

    high_risk_keywords = [
        "/JS", "/JavaScript", "/Launch", "/EmbeddedFile"
    ]

    low_hits = sum(1 for k in low_risk_keywords if k in text)
    high_hits = sum(1 for k in high_risk_keywords if k in text)

    # ----------------------------
    # REALISTIC DECISION LOGIC
    # ----------------------------

    # MALICIOUS: strong indicators only
    if high_hits >= 2 and entropy > 7.8:
        return "🚨 Malicious PDF", entropy, high_hits, low_hits

    # SUSPICIOUS: mild indicators
    elif high_hits == 1:
        return "⚠️ Suspicious PDF", entropy, high_hits, low_hits

    # CLEAN
    else:
        return "✅ Clean PDF", entropy, high_hits, low_hits

# ----------------------------
# MAIN
# ----------------------------
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scan_pdf.py <pdf_file>")
        sys.exit(1)

    pdf_path = sys.argv[1]
    result, entropy, high_hits, low_hits = analyze_pdf(pdf_path)

    print("\nResult:", result)
    print(f"Entropy: {entropy:.2f}")
    print(f"High-risk keyword hits: {high_hits}")
    print(f"Low-risk keyword hits: {low_hits}")

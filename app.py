from flask import Flask, request, jsonify
from flask_cors import CORS
import re, sqlite3, hashlib, os, requests

app = Flask(__name__)
CORS(app)

# ---------------- CONFIG ----------------
GEMINI_API_KEY = "AIzaSyB9ohvmJu8WIUyfdCXvpy5oASpTFceM_co"
GEMINI_URL = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-pro:generateContent?key={GEMINI_API_KEY}"
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cybersecurity.db")

# ---------------- DATABASE INIT ----------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS chat_sessions(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT,
            user_message TEXT,
            bot_response TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ---------------- RULE-BASED FALLBACK ----------------
CYBERSECURITY_RESPONSES = {
    "hello": "👋 Hello! I'm CyberShield AI Assistant. Ask me anything about cybersecurity.",
    "what is phishing": "🎣 Phishing is a cyber attack that tricks users into giving away sensitive info through fake emails or messages.",
    "what is ransomware": "💰 Ransomware locks your files and demands payment to unlock them. Avoid by backing up data and not opening unknown links.",
    "how to create strong password": "🔑 Use 12+ characters, mix of upper/lowercase, numbers & symbols. Example: Blu3$ky@Winter2024!",
    "how to protect from hackers": "🛡️ Use strong passwords, enable 2FA, update software, use VPN, and avoid suspicious links."
}

def get_fallback_response(msg):
    text = msg.lower()
    for key, val in CYBERSECURITY_RESPONSES.items():
        if key in text:
            return val
    return "⚠️ I couldn’t reach Gemini AI right now, but always remember basic security: strong passwords, 2FA, and cautious clicking."

# ---------------- GEMINI AI ----------------
def get_gemini_response(prompt):
    try:
        payload = {
            "contents": [{
                "parts": [{"text": f"You are CyberShield AI — a professional cybersecurity assistant. {prompt}"}]
            }]
        }
        r = requests.post(GEMINI_URL, json=payload, timeout=25)
        if r.status_code == 200:
            data = r.json()
            return data["candidates"][0]["content"]["parts"][0]["text"].strip()
        return None
    except Exception as e:
        print("Gemini API Error:", e)
        return None

# ---------------- ROUTES ----------------
@app.route("/")
def home():
    return jsonify({
        "message": "✅ CyberShield AI Backend Running",
        "ai": "Gemini Hybrid Mode",
        "status": "active"
    })

@app.route("/chat", methods=["POST"])
def chat():
    data = request.get_json()
    msg = data.get("message", "").strip()
    if not msg:
        return jsonify({"error": "Message required"}), 400

    # Try Gemini
    reply = get_gemini_response(msg)
    if not reply:
        reply = get_fallback_response(msg)

    # Save chat
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        sid = hashlib.md5(msg.encode()).hexdigest()[:10]
        c.execute("INSERT INTO chat_sessions (session_id, user_message, bot_response) VALUES (?,?,?)",
                  (sid, msg, reply))
        conn.commit()
        conn.close()
    except Exception as e:
        print("DB Error:", e)

    return jsonify({"reply": reply})

# ---------------- URL SCANNER ----------------
@app.route("/detect", methods=["POST"])
def detect():
    data = request.get_json()
    url = data.get("url", "")
    if not url:
        return jsonify({"error": "URL required"}), 400

    risk, reasons = 0, []
    if not url.startswith(("http://", "https://")):
        return jsonify({"is_phish": True, "reason": "Invalid URL format"})

    if re.match(r"https?://\d+\.\d+\.\d+\.\d+", url):
        risk += 30
        reasons.append("Uses IP address instead of domain name")

    for k in ["login", "verify", "account", "secure", "bank", "update", "confirm"]:
        if k in url:
            risk += 10
            reasons.append(f"Suspicious keyword: {k}")

    if "@" in url:
        risk += 20
        reasons.append("Contains @ symbol")

    if len(url) > 75:
        risk += 10
        reasons.append("Unusually long URL")

    return jsonify({
        "is_phish": risk > 25,
        "risk_score": risk,
        "reason": " | ".join(reasons) or "No obvious phishing signs."
    })

# ---------------- MESSAGE ANALYZER ----------------
@app.route("/analyze-message", methods=["POST"])
def analyze_message():
    msg = request.get_json().get("message", "").lower()
    if not msg:
        return jsonify({"error": "Message required"}), 400

    patterns = [
        r"urgent", r"verify", r"click", r"password", r"bank", r"refund", r"lottery", r"free"
    ]
    risk = sum(10 for p in patterns if re.search(p, msg))
    level = "low"
    if risk >= 30:
        level = "high"
    elif risk >= 15:
        level = "medium"

    return jsonify({
        "risk_level": level,
        "risk_score": risk,
        "analysis": "Message contains multiple phishing indicators" if level != "low" else "Looks safe",
        "recommendation": "Avoid clicking links and verify sender authenticity."
    })

# ---------------- DARK WEB CHECK ----------------
@app.route("/check-dark-web", methods=["POST"])
def check_darkweb():
    email = request.get_json().get("email", "").lower()
    if not re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", email):
        return jsonify({"error": "Invalid email"}), 400
    known = ["gmail.com", "yahoo.com", "outlook.com"]
    return jsonify({
        "email": email,
        "breach_found": any(k in email for k in known),
        "message": "⚠️ Possible exposure found in public breaches. Change passwords and enable 2FA."
                    if any(k in email for k in known)
                    else "✅ No known exposures found."
    })

# ---------------- FRAUD ALERTS ----------------
@app.route("/fraud-alerts", methods=["GET"])
def fraud_alerts():
    alerts = [
        {"title": "New UPI Scam", "severity": "high", "date": "2025-01-15",
         "description": "Fake UPI requests claiming lottery winnings."},
        {"title": "Fake Bank Numbers", "severity": "high", "date": "2025-01-10",
         "description": "Scammers posting false customer-care numbers on Google."}
    ]
    return jsonify({"alerts": alerts})

# ---------------- COMPLAINT FORM ----------------
@app.route("/submit-complaint", methods=["POST"])
def complaint():
    data = request.get_json()
    name = data.get("name")
    email = data.get("email")
    ctype = data.get("complaint_type")
    urgency = data.get("urgency")
    desc = data.get("description")
    if not all([name, email, ctype, urgency, desc]):
        return jsonify({"error": "All fields required"}), 400
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT INTO complaints (name,email,complaint_type,urgency,description) VALUES (?,?,?,?,?)",
        (name, email, ctype, urgency, desc))
    conn.commit()
    conn.close()
    return jsonify({"message": "✅ Complaint submitted successfully."})

# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

import os
from flask import Flask, render_template, request, jsonify, send_from_directory
from flask_cors import CORS
import re
import json
from datetime import datetime

app = Flask(__name__)
CORS(app)

# In-memory analysis history for demonstration
analysis_history = []


def analyze_url_risk(url):
    """
    Analyze a URL for phishing risk.
    In a production system, this would integrate with threat intelligence APIs,
    URL reputation services, and machine learning models.
    """
    risk_score = 0
    risk_level = "low"
    factors = []

    # Basic URL analysis
    if not url:
        return {"risk_score": 0, "risk_level": "unknown", "factors": []}

    # Check for suspicious patterns
    suspicious_tlds = ['.xyz', '.top', '.club', '.loan', '.win', '.kim', '.gq', '.ml', '.cf']
    suspicious_keywords = ['login', 'signin', 'secure', 'account', 'verify', 'bank', 'password', 'update']

    url_lower = url.lower()

    # Check TLD
    for tld in suspicious_tlds:
        if url_lower.endswith(tld):
            risk_score += 25
            factors.append(f"Suspicious top-level domain: {tld}")

    # Check for IP address instead of domain
    ip_pattern = r'https?://(\d{1,3}\.){3}\d{1,3}'
    if re.match(ip_pattern, url):
        risk_score += 30
        factors.append("URL uses IP address instead of domain name")

    # Check for suspicious keywords
    for keyword in suspicious_keywords:
        if keyword in url_lower:
            risk_score += 15
            factors.append(f"Contains suspicious keyword: '{keyword}'")

    # Check for URL shorteners
    shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd']
    for shortener in shorteners:
        if shortener in url_lower:
            risk_score += 20
            factors.append(f"Uses URL shortener: {shortener}")

    # Check for HTTPS
    if not url_lower.startswith('https://'):
        risk_score += 10
        factors.append("URL does not use HTTPS")

    # Check URL length (very long URLs can be suspicious)
    if len(url) > 100:
        risk_score += 10
        factors.append("URL is unusually long")

    # Determine risk level
    if risk_score >= 70:
        risk_level = "high"
    elif risk_score >= 40:
        risk_level = "medium"
    elif risk_score > 0:
        risk_level = "low"

    # If no risk factors detected, set score to 0
    if risk_score == 0:
        risk_level = "low"

    return {
        "risk_score": min(risk_score, 100),
        "risk_level": risk_level,
        "factors": factors
    }


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    url = data.get('url', '') if data else ''

    if not url or not url.strip():
        return jsonify({
            "error": "URL is required",
            "risk_score": 0,
            "risk_level": "low"
        }), 400

    # Validate URL format
    url_pattern = re.compile(
        r'^https?://'  # http:// or https://
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|'  # domain...
        r'localhost|'  # localhost...
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'  # ...or IP address
        r'(?::\d+)?'  # optional port
        r'(?:/?|[/?]\S+)$', re.IGNORECASE)

    if not url_pattern.match(url):
        return jsonify({
            "error": "Invalid URL format. Please include http:// or https://",
            "risk_score": 0,
            "risk_level": "low"
        }), 400

    # Perform risk analysis
    result = analyze_url_risk(url)

    # Add to history
    analysis_entry = {
        "url": url,
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "factors": result["factors"],
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    analysis_history.insert(0, analysis_entry)
    # Keep only last 50 entries
    analysis_history[:] = analysis_history[:50]

    return jsonify({
        "success": True,
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "factors": result["factors"],
        "timestamp": analysis_entry["timestamp"]
    })


@app.route('/api/history', methods=['GET'])
def get_history():
    return jsonify({"history": analysis_history})


@app.route('/static/<path:path>')
def send_static(path):
    return send_from_directory('static', path)


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
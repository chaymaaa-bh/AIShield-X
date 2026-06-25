import re

from ai.url_analyzer import analyze_url
from database.database import get_suspicious_keywords


URL_REGEX = r"(https?://[^\s]+|www\.[^\s]+)"


def analyze_email(email_text: str) -> dict:
    text = email_text.lower()
    indicators = []

    suspicious_keywords = get_suspicious_keywords()
    urls = re.findall(URL_REGEX, email_text)

    detected_keywords = []

    for item in suspicious_keywords:
        keyword = item["keyword"]

        if keyword in text:
            detected_keywords.append(keyword)

            if item["risk_type"] == "social_engineering":
                indicators.append({
                    "code": "urgent_language",
                    "label": "Social engineering wording detected",
                    "evidence": f"Keyword detected: {keyword}"
                })

            if item["risk_type"] == "credential_theft":
                indicators.append({
                    "code": "credential_request",
                    "label": "Credential theft pattern detected",
                    "evidence": f"Keyword detected: {keyword}"
                })

            if item["risk_type"] == "financial_fraud":
                indicators.append({
                    "code": "financial_request",
                    "label": "Financial fraud pattern detected",
                    "evidence": f"Keyword detected: {keyword}"
                })

    if "from:" not in text[:150] and "@" not in text[:150]:
        indicators.append({
            "code": "unknown_sender",
            "label": "Sender not clearly identified",
            "evidence": "No clear sender email address detected at the beginning of the message."
        })

    if urls:
        for url in urls:
            url_result = analyze_url(url)
            indicators.extend(url_result["indicators"])

    if len(detected_keywords) >= 3:
        indicators.append({
            "code": "suspicious_keywords",
            "label": "Multiple suspicious keywords detected",
            "evidence": f"Keywords from Threat Intelligence Database: {', '.join(detected_keywords)}"
        })

    return {
        "input_type": "email",
        "input_value": email_text,
        "indicators": indicators
    }
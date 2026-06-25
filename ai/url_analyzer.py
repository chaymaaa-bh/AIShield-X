import re
from urllib.parse import urlparse
from difflib import SequenceMatcher

from database.database import get_trusted_domains, get_suspicious_keywords


SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly"]


def normalize_url(url: str) -> str:
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    return url


def similar(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def clean_domain(domain: str) -> str:
    return domain.replace("-", "").replace(".", "").replace("0", "o").replace("1", "l")


def analyze_url(url: str) -> dict:
    normalized = normalize_url(url)
    parsed = urlparse(normalized)

    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    full_text = f"{domain} {path}"

    indicators = []

    trusted_domains = get_trusted_domains()
    suspicious_keywords = get_suspicious_keywords()

    if not normalized.startswith("https://"):
        indicators.append({
            "code": "missing_https",
            "label": "Missing HTTPS",
            "evidence": "The URL does not use HTTPS encryption."
        })

    if any(shortener in domain for shortener in SHORTENERS):
        indicators.append({
            "code": "shortened_url",
            "label": "Shortened URL detected",
            "evidence": f"The domain {domain} is a known URL shortener."
        })

    if sum(char.isdigit() for char in domain) >= 2:
        indicators.append({
            "code": "many_digits",
            "label": "Digits detected in domain",
            "evidence": f"The domain {domain} contains digits, which can indicate typosquatting."
        })

    if domain.count("-") >= 2:
        indicators.append({
            "code": "many_hyphens",
            "label": "Many hyphens in domain",
            "evidence": f"The domain {domain} contains several hyphens."
        })

    detected_keywords = []

    for item in suspicious_keywords:
        keyword = item["keyword"]

        if keyword in full_text:
            detected_keywords.append(keyword)

    if detected_keywords:
        indicators.append({
            "code": "suspicious_keywords",
            "label": "Suspicious keywords from Threat Intelligence Database",
            "evidence": f"Detected keywords: {', '.join(detected_keywords)}"
        })

    for item in trusted_domains:
        brand = item["brand"].lower()
        official_domain = item["official_domain"].lower()

        official_clean = clean_domain(official_domain)
        domain_clean = clean_domain(domain)

        brand_token = brand.replace(" ", "").lower()

        if brand_token in domain_clean and official_domain not in domain:
            indicators.append({
                "code": "brand_impersonation",
                "label": "Possible brand impersonation",
                "evidence": f"The domain contains a reference to {item['brand']} but is not the official domain {official_domain}."
            })

        similarity_score = similar(domain_clean, official_clean)

        if similarity_score > 0.70 and official_domain not in domain:
            indicators.append({
                "code": "typosquatting",
                "label": "Possible typosquatting detected",
                "evidence": f"The domain {domain} looks similar to the official domain {official_domain}. Similarity score: {round(similarity_score, 2)}"
            })

    if len(domain) > 35:
        indicators.append({
            "code": "suspicious_domain",
            "label": "Unusually long domain",
            "evidence": f"The domain is unusually long: {domain}"
        })

    if re.search(r"(login|verify|secure|account|password)", full_text) and any(
        brand["brand"].lower().replace(" ", "") in full_text.replace("-", "").replace(".", "")
        for brand in trusted_domains
    ):
        indicators.append({
            "code": "login_form",
            "label": "Login or verification pattern detected",
            "evidence": "The URL combines a known brand with login, verification, or security wording."
        })

    return {
        "input_type": "url",
        "input_value": url,
        "indicators": indicators
    }
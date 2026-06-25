THREAT_WEIGHTS = {
    "missing_https": 20,
    "suspicious_domain": 20,
    "typosquatting": 30,
    "urgent_language": 15,
    "credential_request": 25,
    "financial_request": 25,
    "shortened_url": 20,
    "many_digits": 10,
    "many_hyphens": 10,
    "suspicious_keywords": 15,
    "unknown_sender": 15,
    "attachment_risk": 20,
    "login_form": 25,
    "brand_impersonation": 30,
}


def get_risk_level(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


BASE_RECOMMENDATIONS = {
    "LOW": [
        "No immediate threat detected, but remain cautious.",
        "Verify the sender and domain if you are unsure."
    ],
    "MEDIUM": [
        "Do not interact with the content until it is verified.",
        "Check the sender identity and official website manually."
    ],
    "HIGH": [
        "Do not click on any link or submit personal information.",
        "Report the message to the security team or administrator.",
        "Verify the source through an official communication channel."
    ],
    "CRITICAL": [
        "Immediately stop interacting with this content.",
        "Do not enter passwords, bank details, or personal data.",
        "Report the threat and warn affected users.",
        "If credentials were entered, change the password and enable MFA."
    ]
}


ACTIONS_BY_CODE = {
    "credential_request": [
        "Do not enter your password.",
        "If you already entered credentials, change your password immediately.",
        "Enable multi-factor authentication."
    ],
    "financial_request": [
        "Do not perform any payment or bank transfer.",
        "Contact your bank using the official phone number."
    ],
    "typosquatting": [
        "Compare the domain with the official website.",
        "Avoid accessing the website from the provided link."
    ],
    "brand_impersonation": [
        "Verify the brand domain manually.",
        "Do not trust logos or visual similarity alone."
    ],
    "shortened_url": [
        "Avoid shortened links in suspicious messages.",
        "Expand and verify the final destination before opening."
    ],
}
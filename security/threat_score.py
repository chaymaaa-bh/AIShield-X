from typing import List, Dict, Any
from security.rules import THREAT_WEIGHTS, get_risk_level


def compute_threat_score(indicators: List[Dict[str, Any]]) -> Dict[str, Any]:
    score = 0

    for indicator in indicators:
        code = indicator.get("code", "")
        score += THREAT_WEIGHTS.get(code, 10)

    score = min(score, 100)
    trust_score = max(0, 100 - score)
    risk_level = get_risk_level(score)

    return {
        "threat_score": score,
        "trust_score": trust_score,
        "risk_level": risk_level
    }


def enrich_security_analysis(input_type: str, input_value: str, indicators: List[Dict[str, Any]]) -> Dict[str, Any]:
    score_result = compute_threat_score(indicators)

    return {
        "input_type": input_type,
        "input_value": input_value,
        "threat_score": score_result["threat_score"],
        "trust_score": score_result["trust_score"],
        "risk_level": score_result["risk_level"],
        "indicators": indicators
    }
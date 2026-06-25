from typing import List, Dict, Any
from security.rules import BASE_RECOMMENDATIONS, ACTIONS_BY_CODE


def generate_recommendations(risk_level: str, indicators: List[Dict[str, Any]]) -> List[str]:
    recommendations = list(BASE_RECOMMENDATIONS.get(risk_level, []))
    codes = [indicator.get("code", "") for indicator in indicators]

    for code in codes:
        extra_actions = ACTIONS_BY_CODE.get(code, [])
        for action in extra_actions:
            if action not in recommendations:
                recommendations.append(action)

    return recommendations
import os
from datetime import datetime
from typing import Dict, Any, List


def generate_html_report(
    investigation: Dict[str, Any],
    blockchain_block: Dict[str, Any],
    recommendations: List[str]
) -> str:
    os.makedirs("generated_reports", exist_ok=True)

    report_id = blockchain_block.get("tx_id", "unknown").replace("0x", "")
    report_path = f"generated_reports/aishield_report_{report_id}.html"

    indicators_html = ""
    for indicator in investigation.get("indicators", []):
        indicators_html += f"""
        <li>
            <strong>{indicator.get("label", "Security indicator")}</strong><br>
            <span>{indicator.get("evidence", "")}</span>
        </li>
        """

    recommendations_html = ""
    for recommendation in recommendations:
        recommendations_html += f"<li>{recommendation}</li>"

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>AIShield X Investigation Report</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                background-color: #f4f7fb;
                color: #111827;
                margin: 40px;
            }}
            .container {{
                background: white;
                border-radius: 14px;
                padding: 30px;
                box-shadow: 0 4px 18px rgba(0,0,0,0.08);
            }}
            .badge {{
                display: inline-block;
                padding: 8px 14px;
                border-radius: 8px;
                background: #dc2626;
                color: white;
                font-weight: bold;
            }}
            .hash {{
                word-break: break-all;
                background: #f3f4f6;
                padding: 12px;
                border-radius: 8px;
                font-family: monospace;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>AIShield X - Investigation Report</h1>
            <p><strong>Generated at:</strong> {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>

            <h2>Threat Summary</h2>
            <p><strong>Input Type:</strong> {investigation.get("input_type")}</p>
            <p><strong>Risk Level:</strong> <span class="badge">{investigation.get("risk_level")}</span></p>
            <p><strong>Threat Score:</strong> {investigation.get("threat_score")}/100</p>
            <p><strong>Trust Score:</strong> {investigation.get("trust_score")}/100</p>

            <h2>Detected Indicators</h2>
            <ul>{indicators_html}</ul>

            <h2>Security Recommendations</h2>
            <ul>{recommendations_html}</ul>

            <h2>Blockchain Evidence</h2>
            <p><strong>Transaction ID:</strong> {blockchain_block.get("tx_id")}</p>
            <p><strong>Timestamp:</strong> {blockchain_block.get("timestamp")}</p>
            <p><strong>Previous Hash:</strong></p>
            <div class="hash">{blockchain_block.get("previous_hash")}</div>
            <p><strong>Block Hash:</strong></p>
            <div class="hash">{blockchain_block.get("block_hash")}</div>

            <h2>Conclusion</h2>
            <p>
                This investigation was analyzed by AIShield X and registered as tamper-evident evidence
                using a blockchain-inspired hash chain.
            </p>
        </div>
    </body>
    </html>
    """

    with open(report_path, "w", encoding="utf-8") as file:
        file.write(html)

    return report_path
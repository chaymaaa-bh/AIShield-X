from fastapi import FastAPI
from pydantic import BaseModel

from ai.url_analyzer import analyze_url
from ai.email_analyzer import analyze_email

from security.threat_score import enrich_security_analysis
from security.recommendations import generate_recommendations
from security.blockchain import create_evidence_block, verify_chain

from reports.report_generator import generate_html_report

from database.database import init_db, save_investigation, get_history, get_threat_intelligence

app = FastAPI(
    title="AIShield X API",
    description="AI-powered cyber threat investigation platform",
    version="1.0.0"
)


class AnalyzeRequest(BaseModel):
    input_value: str


@app.on_event("startup")
def startup_event():
    init_db()


def run_pipeline(ai_result: dict) -> dict:
    investigation = enrich_security_analysis(
        input_type=ai_result["input_type"],
        input_value=ai_result["input_value"],
        indicators=ai_result["indicators"]
    )

    recommendations = generate_recommendations(
        investigation["risk_level"],
        investigation["indicators"]
    )

    blockchain_block = create_evidence_block(investigation)

    report_path = generate_html_report(
        investigation=investigation,
        blockchain_block=blockchain_block,
        recommendations=recommendations
    )

    investigation_id = save_investigation(
        investigation=investigation,
        recommendations=recommendations,
        blockchain_block=blockchain_block,
        report_path=report_path
    )

    return {
        "id": investigation_id,
        "investigation": investigation,
        "recommendations": recommendations,
        "blockchain": blockchain_block,
        "report_path": report_path,
        "blockchain_valid": verify_chain()
    }


@app.get("/")
def root():
    return {
        "message": "AIShield X API is running",
        "status": "OK"
    }


@app.post("/analyze/url")
def analyze_url_endpoint(request: AnalyzeRequest):
    ai_result = analyze_url(request.input_value)
    return run_pipeline(ai_result)


@app.post("/analyze/email")
def analyze_email_endpoint(request: AnalyzeRequest):
    ai_result = analyze_email(request.input_value)
    return run_pipeline(ai_result)


@app.get("/history")
def history():
    return get_history()


@app.get("/threat-intelligence")
def threat_intelligence():
    return get_threat_intelligence()
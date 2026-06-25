import streamlit as st
import requests
import pandas as pd


API_URL = "http://127.0.0.1:8000"


st.set_page_config(
    page_title="AIShield X",
    page_icon="🛡️",
    layout="wide"
)


st.title("🛡️ AIShield X")
st.subheader("AI-Powered Cyber Threat Investigation Platform")

st.markdown("""
**Detect. Explain. Secure. Prove.**

Analyze suspicious URLs and emails, receive an explainable threat score,
generate security recommendations, and store tamper-evident evidence on blockchain.
""")


tab_url, tab_email, tab_history, tab_threat_intel = st.tabs([
    "🔗 Analyze URL",
    "📧 Analyze Email",
    "📊 History",
    "🧠 Threat Intelligence DB"
])


def display_result(result: dict):
    investigation = result["investigation"]
    blockchain = result["blockchain"]
    recommendations = result["recommendations"]

    col1, col2, col3 = st.columns(3)

    col1.metric("Threat Score", f"{investigation['threat_score']}/100")
    col2.metric("Trust Score", f"{investigation['trust_score']}/100")
    col3.metric("Risk Level", investigation["risk_level"])

    st.markdown("### 🔍 Detected Indicators")

    if investigation["indicators"]:
        for indicator in investigation["indicators"]:
            st.warning(f"**{indicator['label']}** — {indicator['evidence']}")
    else:
        st.success("No major suspicious indicators detected.")

    st.markdown("### 🛡️ Security Recommendations")
    for rec in recommendations:
        st.info(rec)

    st.markdown("### ⛓️ Blockchain Evidence")
    st.code(f"Transaction ID: {blockchain['tx_id']}")
    st.code(f"Block Hash: {blockchain['block_hash']}")
    st.code(f"Previous Hash: {blockchain['previous_hash']}")

    st.markdown("### 📄 Investigation Report")
    st.success(f"Report generated: {result['report_path']}")


with tab_url:
    st.markdown("## Analyze suspicious URL")

    url = st.text_input(
        "Enter URL",
        placeholder="Example: paypal-security-login.com"
    )

    if st.button("Analyze URL"):
        if not url.strip():
            st.error("Please enter a URL.")
        else:
            with st.spinner("AIShield X is investigating the URL..."):
                response = requests.post(
                    f"{API_URL}/analyze/url",
                    json={"input_value": url}
                )

            if response.status_code == 200:
                display_result(response.json())
            else:
                st.error("Backend error. Check FastAPI server.")


with tab_email:
    st.markdown("## Analyze suspicious email")

    default_email = """From: security@paypa1-support.com

URGENT: Your PayPal account will be suspended in 24 hours.
Please verify your account and confirm your password here:
http://paypal-security-login-update.com
"""

    email = st.text_area(
        "Paste suspicious email content",
        value=default_email,
        height=220
    )

    if st.button("Analyze Email"):
        if not email.strip():
            st.error("Please paste an email.")
        else:
            with st.spinner("AIShield X is investigating the email..."):
                response = requests.post(
                    f"{API_URL}/analyze/email",
                    json={"input_value": email}
                )

            if response.status_code == 200:
                display_result(response.json())
            else:
                st.error("Backend error. Check FastAPI server.")


with tab_history:
    st.markdown("## Investigation History")

    if st.button("Refresh History"):
        response = requests.get(f"{API_URL}/history")

        if response.status_code == 200:
            history = response.json()

            if history:
                df = pd.DataFrame(history)
                st.dataframe(df[[
                    "id",
                    "input_type",
                    "threat_score",
                    "trust_score",
                    "risk_level",
                    "tx_id",
                    "created_at",
                    "report_path"
                ]])
            else:
                st.info("No investigation yet.")
        else:
            st.error("Could not load history.")


with tab_threat_intel:
    st.markdown("## Cyber Threat Intelligence Database")

    st.markdown("""
    AIShield X uses an internal Threat Intelligence Database to compare suspicious inputs
    against trusted domains, phishing keywords, and known attack patterns.
    """)

    if st.button("Load Threat Intelligence Database"):
        response = requests.get(f"{API_URL}/threat-intelligence")

        if response.status_code == 200:
            data = response.json()

            st.markdown("### Trusted Domains")
            st.dataframe(pd.DataFrame(data["trusted_domains"]))

            st.markdown("### Suspicious Keywords")
            st.dataframe(pd.DataFrame(data["suspicious_keywords"]))

            st.markdown("### Phishing Patterns")
            st.dataframe(pd.DataFrame(data["phishing_patterns"]))
        else:
            st.error("Could not load Threat Intelligence Database.")
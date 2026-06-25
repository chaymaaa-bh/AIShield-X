import sqlite3
import json
import os
from datetime import datetime
from typing import Dict, Any, List


DB_PATH = "data/aishield.db"


def get_connection():
    os.makedirs("data", exist_ok=True)
    return sqlite3.connect(DB_PATH)


def init_db():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS trusted_domains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        brand TEXT NOT NULL,
        official_domain TEXT NOT NULL UNIQUE,
        category TEXT NOT NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS suspicious_keywords (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        keyword TEXT NOT NULL UNIQUE,
        risk_type TEXT NOT NULL,
        severity INTEGER NOT NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS phishing_patterns (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pattern TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL,
        severity INTEGER NOT NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS investigations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        input_type TEXT NOT NULL,
        input_value TEXT NOT NULL,
        threat_score INTEGER NOT NULL,
        trust_score INTEGER NOT NULL,
        risk_level TEXT NOT NULL,
        indicators TEXT NOT NULL,
        recommendations TEXT NOT NULL,
        tx_id TEXT NOT NULL,
        block_hash TEXT NOT NULL,
        report_path TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """)

    connection.commit()
    connection.close()

    seed_threat_intelligence()


def seed_threat_intelligence():
    connection = get_connection()
    cursor = connection.cursor()

    trusted_domains = [
        ("PayPal", "paypal.com", "payment"),
        ("Microsoft", "microsoft.com", "technology"),
        ("Google", "google.com", "technology"),
        ("Amazon", "amazon.com", "ecommerce"),
        ("Netflix", "netflix.com", "streaming"),
        ("BNP Paribas", "bnpparibas.fr", "banking"),
        ("BNP Paribas", "mabanque.bnpparibas", "banking"),
        ("Apple", "apple.com", "technology"),
        ("Facebook", "facebook.com", "social"),
        ("Instagram", "instagram.com", "social"),
        ("LinkedIn", "linkedin.com", "professional"),
    ]

    suspicious_keywords = [
        ("urgent", "social_engineering", 15),
        ("immediately", "social_engineering", 15),
        ("suspend", "account_takeover", 20),
        ("blocked", "account_takeover", 20),
        ("verify", "credential_theft", 15),
        ("password", "credential_theft", 25),
        ("login", "credential_theft", 20),
        ("security alert", "social_engineering", 20),
        ("confirm identity", "identity_theft", 25),
        ("bank", "financial_fraud", 20),
        ("payment", "financial_fraud", 20),
        ("refund", "financial_fraud", 20),
        ("invoice", "financial_fraud", 20),
        ("wallet", "financial_fraud", 20),
        ("limited access", "account_takeover", 20),
        ("final warning", "social_engineering", 25),
    ]

    phishing_patterns = [
        ("brand + login", "A known brand name combined with login wording.", 25),
        ("brand + verify", "A known brand name combined with account verification.", 25),
        ("brand + security", "A known brand name combined with security pressure.", 25),
        ("account + suspended", "Message claims the account will be suspended.", 25),
        ("password + confirm", "Message asks the user to confirm password.", 30),
        ("bank + urgent", "Financial urgency pattern.", 30),
        ("refund + payment", "Refund/payment scam pattern.", 25),
    ]

    cursor.executemany("""
    INSERT OR IGNORE INTO trusted_domains (brand, official_domain, category)
    VALUES (?, ?, ?)
    """, trusted_domains)

    cursor.executemany("""
    INSERT OR IGNORE INTO suspicious_keywords (keyword, risk_type, severity)
    VALUES (?, ?, ?)
    """, suspicious_keywords)

    cursor.executemany("""
    INSERT OR IGNORE INTO phishing_patterns (pattern, description, severity)
    VALUES (?, ?, ?)
    """, phishing_patterns)

    connection.commit()
    connection.close()


def get_trusted_domains() -> List[Dict[str, Any]]:
    init_tables_only()

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
    SELECT brand, official_domain, category
    FROM trusted_domains
    """)

    rows = cursor.fetchall()
    connection.close()

    return [
        {
            "brand": row[0],
            "official_domain": row[1],
            "category": row[2]
        }
        for row in rows
    ]


def get_suspicious_keywords() -> List[Dict[str, Any]]:
    init_tables_only()

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
    SELECT keyword, risk_type, severity
    FROM suspicious_keywords
    """)

    rows = cursor.fetchall()
    connection.close()

    return [
        {
            "keyword": row[0],
            "risk_type": row[1],
            "severity": row[2]
        }
        for row in rows
    ]


def get_phishing_patterns() -> List[Dict[str, Any]]:
    init_tables_only()

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
    SELECT pattern, description, severity
    FROM phishing_patterns
    """)

    rows = cursor.fetchall()
    connection.close()

    return [
        {
            "pattern": row[0],
            "description": row[1],
            "severity": row[2]
        }
        for row in rows
    ]


def get_threat_intelligence() -> Dict[str, Any]:
    return {
        "trusted_domains": get_trusted_domains(),
        "suspicious_keywords": get_suspicious_keywords(),
        "phishing_patterns": get_phishing_patterns()
    }


def init_tables_only():
    os.makedirs("data", exist_ok=True)

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS trusted_domains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        brand TEXT NOT NULL,
        official_domain TEXT NOT NULL UNIQUE,
        category TEXT NOT NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS suspicious_keywords (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        keyword TEXT NOT NULL UNIQUE,
        risk_type TEXT NOT NULL,
        severity INTEGER NOT NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS phishing_patterns (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pattern TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL,
        severity INTEGER NOT NULL
    )
    """)

    connection.commit()
    connection.close()


def save_investigation(
    investigation: Dict[str, Any],
    recommendations: List[str],
    blockchain_block: Dict[str, Any],
    report_path: str
) -> int:
    init_db()

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
    INSERT INTO investigations (
        input_type,
        input_value,
        threat_score,
        trust_score,
        risk_level,
        indicators,
        recommendations,
        tx_id,
        block_hash,
        report_path,
        created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        investigation.get("input_type"),
        investigation.get("input_value"),
        investigation.get("threat_score"),
        investigation.get("trust_score"),
        investigation.get("risk_level"),
        json.dumps(investigation.get("indicators", [])),
        json.dumps(recommendations),
        blockchain_block.get("tx_id"),
        blockchain_block.get("block_hash"),
        report_path,
        datetime.utcnow().isoformat()
    ))

    investigation_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return investigation_id


def get_history(limit: int = 20) -> List[Dict[str, Any]]:
    init_db()

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
    SELECT
        id,
        input_type,
        input_value,
        threat_score,
        trust_score,
        risk_level,
        indicators,
        recommendations,
        tx_id,
        block_hash,
        report_path,
        created_at
    FROM investigations
    ORDER BY id DESC
    LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()
    connection.close()

    history = []

    for row in rows:
        history.append({
            "id": row[0],
            "input_type": row[1],
            "input_value": row[2],
            "threat_score": row[3],
            "trust_score": row[4],
            "risk_level": row[5],
            "indicators": json.loads(row[6]),
            "recommendations": json.loads(row[7]),
            "tx_id": row[8],
            "block_hash": row[9],
            "report_path": row[10],
            "created_at": row[11],
        })

    return history
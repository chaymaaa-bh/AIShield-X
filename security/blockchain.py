import hashlib
import json
import os
from datetime import datetime
from typing import Dict, Any


LEDGER_PATH = "data/blockchain_ledger.json"


def ensure_ledger_exists():
    os.makedirs("data", exist_ok=True)

    if not os.path.exists(LEDGER_PATH):
        with open(LEDGER_PATH, "w", encoding="utf-8") as file:
            json.dump([], file, indent=4)


def sha256_hash(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def load_ledger():
    ensure_ledger_exists()

    with open(LEDGER_PATH, "r", encoding="utf-8") as file:
        return json.load(file)


def save_ledger(ledger):
    ensure_ledger_exists()

    with open(LEDGER_PATH, "w", encoding="utf-8") as file:
        json.dump(ledger, file, indent=4)


def create_evidence_block(investigation: Dict[str, Any]) -> Dict[str, Any]:
    ledger = load_ledger()
    previous_hash = ledger[-1]["block_hash"] if ledger else "GENESIS"
    timestamp = datetime.utcnow().isoformat()

    evidence_payload = {
        "input_type": investigation.get("input_type"),
        "input_hash": sha256_hash(investigation.get("input_value", "")),
        "threat_score": investigation.get("threat_score"),
        "risk_level": investigation.get("risk_level"),
        "indicators": investigation.get("indicators", []),
        "timestamp": timestamp,
        "previous_hash": previous_hash
    }

    block_hash = sha256_hash(json.dumps(evidence_payload, sort_keys=True))

    block = {
        "block_id": len(ledger) + 1,
        "tx_id": "0x" + block_hash[:24],
        "timestamp": timestamp,
        "previous_hash": previous_hash,
        "block_hash": block_hash,
        "evidence": evidence_payload
    }

    ledger.append(block)
    save_ledger(ledger)

    return block


def verify_chain() -> bool:
    ledger = load_ledger()

    for index in range(1, len(ledger)):
        if ledger[index]["previous_hash"] != ledger[index - 1]["block_hash"]:
            return False

    return True
import sqlite3
from datetime import datetime, timezone
from typing import List, Literal, Optional
from urllib.parse import urlparse
import tldextract
import whois
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="VendorShield Trust API", version="0.2.0")
DB_PATH = "vendorshield.db"

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scam_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                platform TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        count = conn.execute("SELECT COUNT(*) FROM scam_reports").fetchone()[0]
        if count == 0:
            now = datetime.now(timezone.utc).isoformat()
            seed_data = [
                ("luxegadgets_ng_deals", "instagram", "Collected bank transfer for iPhone and blocked buyer.", now),
                ("fast-iphone-clearance.shop", "website", "Fake storefront cloning legitimate electronics store.", now),
                ("+2348000000000", "whatsapp", "Advance-fee delivery scam.", now),
            ]
            conn.executemany(
                "INSERT INTO scam_reports (target, platform, reason, created_at) VALUES (?, ?, ?, ?)",
                seed_data,
            )

init_db()

class VerificationRequest(BaseModel):
    identifier: str
    platform: Literal["website", "instagram", "whatsapp", "tiktok", "marketplace", "other"]
    payment_method: Optional[Literal["escrow", "card_gateway", "bank_transfer", "crypto", "unknown"]] = "unknown"
    bio_or_chat_text: Optional[str] = ""

class VerificationResponse(BaseModel):
    normalized_target: str
    trust_score: int
    risk_level: Literal["LOW_RISK", "CAUTION", "HIGH_RISK"]
    report_count: int
    flags: List[str]
    positives: List[str]

class ScamReportRequest(BaseModel):
    identifier: str
    platform: Literal["website", "instagram", "whatsapp", "tiktok", "marketplace", "other"]
    reason: str

def normalize_identifier(raw: str) -> str:
    cleaned = raw.strip().lower()
    if cleaned.startswith("http://") or cleaned.startswith("https://"):
        parsed = urlparse(cleaned)
        ext = tldextract.extract(parsed.netloc)
        return f"{ext.domain}.{ext.suffix}" if ext.suffix else parsed.netloc
    return cleaned.lstrip("@")

def check_domain_age_days(domain: str) -> Optional[int]:
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)
            return (datetime.now(timezone.utc) - creation).days
    except Exception:
        return None
    return None

def analyze_scam_language(text: str) -> List[str]:
    triggers = ["pay within 10 minutes", "no refunds", "dm to pay", "promo ends today", "family and friends"]
    return [phrase for phrase in triggers if phrase in text.lower()]

@app.post("/api/v1/report")
async def report_scam(req: ScamReportRequest):
    target = normalize_identifier(req.identifier)
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO scam_reports (target, platform, reason, created_at) VALUES (?, ?, ?, ?)",
            (target, req.platform, req.reason.strip(), now),
        )
    return {"status": "recorded", "normalized_target": target, "message": "Thank you for helping protect other shoppers."}

@app.post("/api/v1/verify", response_model=VerificationResponse)
async def verify_vendor(req: VerificationRequest):
    target = normalize_identifier(req.identifier)
    score = 50
    flags: List[str] = []
    positives: List[str] = []

    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute(
            "SELECT reason FROM scam_reports WHERE target = ? ORDER BY id DESC", (target,)
        ).fetchall()

    report_count = len(rows)
    if report_count > 0:
        penalty = 30 if report_count == 1 else 50
        score -= penalty
        latest_reason = rows[0][0]
        flags.append(f"Reported {report_count} time(s) by users. Latest: {latest_reason}")

    if req.platform == "website" and "." in target:
        age_days = check_domain_age_days(target)
        if age_days is not None:
            if age_days < 30:
                score -= 25
                flags.append(f"Newly registered domain ({age_days} days old).")
            elif age_days > 365:
                score += 15
                positives.append(f"Established domain ({age_days // 365}+ years old).")
        else:
            score -= 10
            flags.append("Domain registration details hidden or unavailable.")

    if req.payment_method in ["bank_transfer", "crypto"]:
        score -= 15
        flags.append("High-risk payment method requested (no buyer chargeback protection).")
    elif req.payment_method in ["escrow", "card_gateway"]:
        score += 15
        positives.append("Supports protected payment or escrow.")

    if req.bio_or_chat_text:
        scam_phrases = analyze_scam_language(req.bio_or_chat_text)
        if scam_phrases:
            score -= 15
            flags.append(f"High-pressure sales language detected: {', '.join(scam_phrases)}.")

    final_score = max(0, min(100, score))

    if final_score >= 80:
        risk_level = "LOW_RISK"
    elif final_score >= 50:
        risk_level = "CAUTION"
    else:
        risk_level = "HIGH_RISK"

    return VerificationResponse(
        normalized_target=target,
        trust_score=final_score,
        risk_level=risk_level,
        report_count=report_count,
        flags=flags,
        positives=positives,
    )

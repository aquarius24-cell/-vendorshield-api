from datetime import datetime, timezone
from typing import List, Optional
from urllib.parse import urlparse
import os
import re

import requests
import tldextract
import whois
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(
    title="VendorShield Trust API",
    description="Global online vendor and product legitimacy verification API for consumers worldwide.",
    version="1.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SUPABASE_URL = os.getenv("SUPABASE_URL", "").rstrip("/")
SUPABASE_KEY = os.getenv("SUPABASE_KEY", "")

VERIFIED_DOMAINS = {
    "amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de",
    "ebay.com", "aliexpress.com", "alibaba.com", "etsy.com",
    "walmart.com", "target.com", "bestbuy.com", "shopify.com",
    "asos.com", "shein.com", "temu.com",
    "stripe.com", "paypal.com", "paystack.com", "flutterwave.com",
    "adyen.com", "square.com", "klarna.com",
    "jumia.com.ng", "konga.com", "jiji.ng", "takealot.com",
    "flipkart.com", "mercadolibre.com", "rakuten.co.jp",
}

KNOWN_SCAM_ENTITIES = {
    "fast-iphone-clearance.shop": {"reports": 14, "reason": "Reported fake electronics clearance storefront."},
    "luxury-outlet-deals.xyz": {"reports": 9, "reason": "Multiple non-delivery complaints after direct transfer."},
    "@verified_luxury_resell_deals": {"reports": 22, "reason": "Impersonates legitimate boutiques and blocks buyers after payment."},
}

HIGH_RISK_TLDS = {"shop", "xyz", "top", "click", "buzz", "icu", "monster", "gq", "tk", "ml", "cf", "ga", "work", "loan"}

SCAM_PHRASES = [
    "no refund", "no refunds", "payment validates order",
    "pay before delivery only", "promo ends in 1 hour",
    "send gift card", "kindly pay into personal",
    "100% legit no scam", "dm to order fast",
    "friends and family only", "crypto payment only", "wire transfer only",
]

SAFE_PAYMENT_METHODS = {"escrow", "card_gateway", "credit_card", "stripe", "paypal", "apple_pay", "google_pay", "klarna", "paystack", "flutterwave", "pay_on_delivery"}
RISKY_PAYMENT_METHODS = {"bank_transfer", "wire_transfer", "zelle", "cashapp", "venmo_friends", "crypto", "gift_card"}
class VendorVerifyRequest(BaseModel):
    identifier: str = Field(..., example="asos.com")
    platform: str = Field(default="website", example="website")
    payment_method: str = Field(default="unknown", example="card_gateway")
    bio_or_chat_text: Optional[str] = Field(default="", example="")


class VendorVerifyResponse(BaseModel):
    normalized_target: str
    platform: str
    trust_score: int
    risk_level: str
    report_count: int
    flags: List[str]
    positives: List[str]
    recommendation: str


class ScamReportRequest(BaseModel):
    identifier: str = Field(..., example="@suspicious_store")
    platform: str = Field(default="instagram", example="instagram")
    reason: str = Field(..., example="Took payment and never shipped the item.")


def supabase_headers() -> dict:
    return {
        "apikey": SUPABASE_KEY,
        "Authorization": f"Bearer {SUPABASE_KEY}",
        "Content-Type": "application/json",
    }


def save_report_to_db(target: str, platform: str, reason: str) -> Optional[int]:
    if not SUPABASE_URL or not SUPABASE_KEY:
        return None
    try:
        requests.post(
            f"{SUPABASE_URL}/rest/v1/scam_reports",
            headers={**supabase_headers(), "Prefer": "return=minimal"},
            json={"normalized_target": target, "platform": platform, "reason": reason},
            timeout=5,
        )
        res = requests.get(
            f"{SUPABASE_URL}/rest/v1/scam_reports",
            headers=supabase_headers(),
            params={"normalized_target": f"eq.{target}", "select": "id"},
            timeout=5,
        )
        if res.status_code == 200:
            return len(res.json())
    except Exception:
        return None
    return None


def get_reports_from_db(target: str) -> Optional[dict]:
    if not SUPABASE_URL or not SUPABASE_KEY:
        return None
    try:
        res = requests.get(
            f"{SUPABASE_URL}/rest/v1/scam_reports",
            headers=supabase_headers(),
            params={"normalized_target": f"eq.{target}", "select": "reason", "order": "created_at.desc"},
            timeout=5,
        )
        if res.status_code == 200:
            rows = res.json()
            if rows:
                return {"reports": len(rows), "reason": rows[0]["reason"]}
    except Exception:
        return None
    return None
def normalize_identifier(raw: str, platform: str) -> str:
    cleaned = raw.strip().lower()
    if platform == "website" or ("." in cleaned and not cleaned.startswith("@")):
        if not cleaned.startswith(("http://", "https://")):
            cleaned = "https://" + cleaned
        parsed = urlparse(cleaned)
        host = parsed.netloc or parsed.path
        extracted = tldextract.extract(host)
        if extracted.domain and extracted.suffix:
            return f"{extracted.domain}.{extracted.suffix}"
        return host.replace("www.", "").strip("/")
    if platform in {"instagram", "tiktok", "twitter", "x"}:
        handle = cleaned.split("/")[-1]
        return handle if handle.startswith("@") else f"@{handle}"
    if platform == "whatsapp":
        return re.sub(r"[^\d+]", "", cleaned)
    return cleaned


def check_live_https(domain: str) -> dict:
    try:
        resp = requests.get(f"https://{domain}", timeout=5, allow_redirects=True, headers={"User-Agent": "VendorShieldGlobalBot/1.1"})
        return {"reachable": resp.status_code < 500}
    except requests.exceptions.SSLError:
        return {"reachable": False, "ssl_error": True}
    except Exception:
        return {"reachable": False, "ssl_error": False}


def check_domain_age_days(domain: str) -> Optional[int]:
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if isinstance(creation_date, datetime):
            if creation_date.tzinfo is None:
                creation_date = creation_date.replace(tzinfo=timezone.utc)
            return max((datetime.now(timezone.utc) - creation_date).days, 0)
    except Exception:
        return None
    return None


def get_risk_label(score: int) -> tuple[str, str]:
    if score >= 80:
        return "LOW_RISK", "Strong trust signals detected. Always keep your order receipt."
    if score >= 55:
        return "CAUTION", "Mixed or limited signals. Verify business details or pay with buyer protection (card/escrow)."
    return "HIGH_RISK", "High fraud risk. Avoid irreversible transfers or unverified sellers."


@app.get("/")
def health_check():
    return {
        "status": "online",
        "service": "VendorShield Global Trust API",
        "version": "1.1.0",
        "database_connected": bool(SUPABASE_URL and SUPABASE_KEY),
    }


@app.post("/api/v1/verify", response_model=VendorVerifyResponse)
def verify_vendor(payload: VendorVerifyRequest):
    platform = payload.platform.strip().lower()
    target = normalize_identifier(payload.identifier, platform)
    payment = payload.payment_method.strip().lower()
    text_blob = (payload.bio_or_chat_text or "").lower()

    score = 50
    flags: List[str] = []
    positives: List[str] = []
    report_count = 0

    db_scam = get_reports_from_db(target)
    seed_scam = KNOWN_SCAM_ENTITIES.get(target)
    if db_scam or seed_scam:
        report_count = (db_scam["reports"] if db_scam else 0) + (seed_scam["reports"] if seed_scam else 0)
        latest_reason = db_scam["reason"] if db_scam else seed_scam["reason"]
        score -= min(45, 20 + report_count * 2)
        flags.append(f"Reported {report_count} time(s): {latest_reason}")

    if target in VERIFIED_DOMAINS:
        score = 94
        positives.append("Verified established global marketplace or payment platform.")
    elif platform == "website":
        extracted = tldextract.extract(target)
        tld = extracted.suffix.lower()
        if tld in HIGH_RISK_TLDS:
            score -= 15
            flags.append(f"Uses a high-risk domain extension (.{tld}) frequently seen on temporary scam sites.")

        age_days = check_domain_age_days(target)
        site_health = check_live_https(target)

        if age_days is not None:
            if age_days < 45:
                score -= 22
                flags.append(f"Newly registered domain ({age_days} days old) — common trait of pop-up scam stores.")
            elif age_days < 180:
                score -= 5
                flags.append(f"Relatively young domain ({age_days} days old).")
            elif age_days > 730:
                score += 22
                positives.append(f"Well-established domain ({age_days // 365}+ years old).")
            else:
                score += 12
                positives.append(f"Active domain registered {age_days} days ago.")
        else:
            if site_health.get("reachable"):
                score += 10
                positives.append("Website is live and secured with a valid HTTPS/SSL certificate.")
            elif site_health.get("ssl_error"):
                score -= 20
                flags.append("Website has an invalid or insecure SSL certificate.")
            else:
                score -= 12
                flags.append("Website could not be reached over HTTPS.")

        if age_days is not None and site_health.get("reachable"):
            score += 6
            positives.append("Valid HTTPS/SSL security active.")
    elif platform in {"instagram", "whatsapp", "tiktok", "facebook", "x", "twitter"}:
        score -= 5
        flags.append(f"Social/messaging seller ({platform}) — verify independent reviews and avoid direct transfers.")

    if payment in SAFE_PAYMENT_METHODS:
        score += 15
        positives.append(f"Supports buyer-protected payment method ({payment}).")
    elif payment in RISKY_PAYMENT_METHODS:
        score -= 12
        flags.append(f"Irreversible payment method requested ({payment}) — no chargeback protection.")

    matched_phrases = [phrase for phrase in SCAM_PHRASES if phrase in text_blob]
    if matched_phrases:
        score -= min(25, len(matched_phrases) * 10)
        flags.append(f"High-pressure or no-refund language detected: {', '.join(matched_phrases)}.")

    score = max(0, min(100, score))
    risk_level, recommendation = get_risk_label(score)

    return VendorVerifyResponse(
        normalized_target=target,
        platform=platform,
        trust_score=score,
        risk_level=risk_level,
        report_count=report_count,
        flags=flags,
        positives=positives,
        recommendation=recommendation,
    )


@app.post("/api/v1/report")
def report_scam(report: ScamReportRequest):
    platform = report.platform.strip().lower()
    target = normalize_identifier(report.identifier, platform)

    db_total = save_report_to_db(target, platform, report.reason)

    if target in KNOWN_SCAM_ENTITIES:
        KNOWN_SCAM_ENTITIES[target]["reports"] += 1
        KNOWN_SCAM_ENTITIES[target]["reason"] = report.reason
    else:
        KNOWN_SCAM_ENTITIES[target] = {"reports": 1, "reason": report.reason}

    total_reports = db_total if db_total is not None else KNOWN_SCAM_ENTITIES[target]["reports"]

    return {
        "status": "recorded",
        "normalized_target": target,
        "total_reports": total_reports,
        "saved_permanently": db_total is not None,
        "message": "Report recorded and added to VendorShield global intelligence.",
    }

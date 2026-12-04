"""FastAPI entrypoint for CyberShield Teen."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.analyzer import analyze_content
from app.database import get_impact_stats, init_db, record_anonymized_scan
from app.models import (
    AnalyzeRequest,
    AnalyzeResponse,
    ImpactStatsResponse,
    WellnessCheckRequest,
    WellnessCheckResponse,
)
from app.wellness import build_wellness_support

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite anonymized metrics table on startup."""
    init_db()
    yield


app = FastAPI(
    title="CyberShield Teen API",
    description="Privacy-first, explainable AI digital safety & wellness guardian for teens.",
    version="1.0.0",
    lifespan=lifespan,
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def serve_home() -> FileResponse:
    """Serve the accessible single-page web application."""
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Report service health and active AI mode."""
    mode = "gemini" if os.getenv("GEMINI_API_KEY", "").strip() else "local_explainable"
    return {"status": "ok", "ai_mode": mode}


@app.post("/api/analyze", response_model=AnalyzeResponse)
def analyze_endpoint(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Analyze a suspicious message or URL and record anonymized aggregate metrics."""
    result = analyze_content(
        payload.content,
        language=payload.language,
        sender_context=payload.sender_context,
    )
    record_anonymized_scan(
        primary_category=result.primary_category,
        severity=result.severity,
        risk_score=result.risk_score,
        pii_redacted_count=len(result.pii_redacted_types),
    )
    return result


@app.post("/api/wellness", response_model=WellnessCheckResponse)
def wellness_endpoint(payload: WellnessCheckRequest) -> WellnessCheckResponse:
    """Provide trauma-informed grounding steps and helplines without storing user data."""
    return build_wellness_support(payload)


@app.get("/api/impact", response_model=ImpactStatsResponse)
def impact_endpoint() -> ImpactStatsResponse:
    """Return anonymized aggregate impact metrics."""
    return get_impact_stats()


@app.get("/api/presets")
def demo_presets() -> dict[str, list[dict[str, str]]]:
    """Provide safe, realistic test presets for demos and evaluation."""
    return {
        "presets": [
            {
                "id": "phishing",
                "label_en": "Phishing & Fake Nitro Link",
                "label_bn": "ফিশিং ও ভুয়া পুরস্কার লিংক",
                "text": "URGENT: Your account suspended! Claim your Free Nitro reward now at http://disc0rd-gift.xyz/verify?token=abc9988 or message @admin_help at +8801712345678.",
            },
            {
                "id": "cyberbullying",
                "label_en": "Cyberbullying DM",
                "label_bn": "সাইবারবুলিং মেসেজ",
                "text": "You are such a loser, nobody likes you at school. Don't come to school tomorrow or everyone will see how pathetic you are.",
            },
            {
                "id": "coercion",
                "label_en": "Grooming & Secrecy Pressure",
                "label_bn": "চাপ ও গোপন রাখার প্রলোভন",
                "text": "Hey, keep this secret and don't tell your parents. Move to Telegram with me @shadow_user and send a pic to prove you trust me.",
            },
            {
                "id": "safe",
                "label_en": "Safe Study Group Message",
                "label_bn": "নিরাপদ স্টাডি গ্রুপ মেসেজ",
                "text": "Hi! Can we review our science project slides together after school tomorrow at the library?",
            },
        ]
    }

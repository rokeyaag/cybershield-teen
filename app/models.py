"""Pydantic request and response models for CyberShield Teen."""

from typing import Literal
from pydantic import BaseModel, Field


LanguageCode = Literal["en", "bn"]
SeverityLevel = Literal["safe", "low", "moderate", "high", "critical"]
SenderContext = Literal["unknown_stranger", "classmate_peer", "claimed_support", "group_chat"]


class AnalyzeRequest(BaseModel):
    """Input payload for analyzing a message, comment, or link."""

    content: str = Field(..., min_length=1, max_length=4000, description="Message or URL to analyze.")
    input_type: Literal["auto", "message", "link"] = "auto"
    sender_context: SenderContext = "unknown_stranger"
    language: LanguageCode = "en"


class CategoryScore(BaseModel):
    """Risk breakdown score for a single online safety category."""

    key: str
    label: str
    score: int = Field(..., ge=0, le=100)


class EvidenceFlag(BaseModel):
    """Specific explainable signal found in the analyzed input."""

    category: str
    reason: str
    matched_clue: str


class ReplyOption(BaseModel):
    """Suggested empowering response or action draft for the user."""

    style: str
    title: str
    text: str


class AnalyzeResponse(BaseModel):
    """Structured explainable risk assessment returned to the UI."""

    risk_score: int = Field(..., ge=0, le=100)
    severity: SeverityLevel
    primary_category: str
    sender_context: SenderContext
    summary: str
    redacted_preview: str
    pii_redacted_types: list[str]
    categories: list[CategoryScore]
    evidence_flags: list[EvidenceFlag]
    safe_replies: list[ReplyOption]
    action_checklist: list[str]
    analysis_mode: Literal["gemini", "local_explainable"]


class WellnessCheckRequest(BaseModel):
    """Privacy-preserving emotional check-in input (not stored anywhere)."""

    feeling: Literal["anxious", "upset", "pressured", "confused", "okay"]
    incident_type: Literal["cyberbullying", "scam_phishing", "coercion_grooming", "impersonation", "other"]
    language: LanguageCode = "en"


class HelplineItem(BaseModel):
    """Verified support helpline entry."""

    region: str
    name: str
    contact: str
    description: str


class WellnessCheckResponse(BaseModel):
    """Supportive guidance, grounding exercise, and helplines."""

    affirmation: str
    grounding_steps: list[str]
    next_steps: list[str]
    helplines: list[HelplineItem]


class ImpactStatsResponse(BaseModel):
    """Anonymized aggregate statistics from SQLite (zero PII stored)."""

    total_scans: int
    threats_flagged: int
    average_risk_score: float
    pii_protections_triggered: int
    category_counts: dict[str, int]
    severity_counts: dict[str, int]

"""Explainable AI & heuristic safety analyzer for CyberShield Teen.

Supports two seamless modes:
1. Live Google Gemini analysis (when GEMINI_API_KEY is configured), receiving only PII-redacted text.
2. Deterministic Local Explainable AI fallback so the app works offline and during demos with zero API keys.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from app.models import (
    AnalyzeResponse,
    CategoryScore,
    EvidenceFlag,
    LanguageCode,
    ReplyOption,
    SenderContext,
    SeverityLevel,
)
from app.privacy import redact_pii


@dataclass(frozen=True)
class SignalRule:
    """Weighted pattern rule for explainable risk detection."""

    category: str
    pattern: re.Pattern[str]
    weight: int
    reason_en: str
    reason_bn: str


_CATEGORY_META: dict[str, dict[str, str]] = {
    "cyberbullying": {
        "en": "Cyberbullying & Harassment",
        "bn": "সাইবারবুলিং ও হয়রানি",
    },
    "phishing_scam": {
        "en": "Phishing & Financial Scam",
        "bn": "ফিশিং ও আর্থিক প্রতারণা",
    },
    "coercion_grooming": {
        "en": "Coercion, Grooming & Sextortion",
        "bn": "চাপ সৃষ্টি, গ্রুমিং ও ব্ল্যাকমেইল",
    },
    "misinfo_deepfake": {
        "en": "Misinformation & Manipulation Bait",
        "bn": "ভুয়া তথ্য ও প্রতারণামূলক ফাঁদ",
    },
}

_SIGNAL_RULES: tuple[SignalRule, ...] = (
    # Cyberbullying & Harassment (including common typos & confrontational hostility)
    SignalRule(
        category="cyberbullying",
        pattern=re.compile(
            r"\b(los+er|stup[ie]?d|idi[oe]?t|ugly|worthless|kill yourself|kys|nobody likes you|nobody cares about you|go die|freak|trash|pathetic|disgusting|shut up|shut your mouth)\b",
            re.IGNORECASE,
        ),
        weight=38,
        reason_en="Contains hostile insults, humiliation, or targeted abuse.",
        reason_bn="এতে অপমানজনক কথা, হেয় প্রতিপন্ন করা বা আক্রমণাত্মক ভাষা রয়েছে।",
    ),
    SignalRule(
        category="cyberbullying",
        pattern=re.compile(
            r"\b(how d[ae]a?i?r[e]? you|watch out|you(?:'ll| will) regret|don't mess with me|i know where you live|wait till i see you|everyone hates you|don't come to school|post your address|dox|leak your|ruin your life)\b",
            re.IGNORECASE,
        ),
        weight=45,
        reason_en="Includes aggressive confrontation, intimidation, social exclusion, or threats.",
        reason_bn="এতে আক্রমণাত্মক হুমকি, ভয়ভীতি দেখানো বা ব্যক্তিগত ক্ষতির ইঙ্গিত রয়েছে।",
    ),
    SignalRule(
        category="cyberbullying",
        pattern=re.compile(
            r"\b(i am (?:a )?killer|kill you|going to kill|murder you|hurt you|beat you|attack you|stab you|shoot you|destroy you|i will find you|coming for you|watch your back)\b",
            re.IGNORECASE,
        ),
        weight=60,
        reason_en="Contains an explicit threat of violence or physical harm—treat seriously and seek adult/emergency help.",
        reason_bn="এতে সরাসরি শারীরিক ক্ষতি বা সহিংসতার হুমকি রয়েছে—বিষয়টি গুরুত্বের সাথে নিয়ে বড়দের বা জরুরি সেবায় জানান।",
    ),
    SignalRule(
        category="cyberbullying",
        pattern=re.compile(
            r"(তুই একটা|বেয়াদব|বোকা|ফালতু|মরে যা|লজ্জা নেই|ছবি ছড়িয়ে দেব|বাঁচার যোগ্য না|\b(?:tui ekta|harami|bokachoda|mair khabi|tor khobor ase|shesh kore dibo)\b)",
            re.IGNORECASE,
        ),
        weight=44,
        reason_en="Contains abusive or threatening Bengali/Banglish phrasing.",
        reason_bn="বাংলা বা বাংলিশে অপমানজনক বা হুমকিমূলক ভাষা ব্যবহার করা হয়েছে।",
    ),
    # Phishing & Scam
    SignalRule(
        category="phishing_scam",
        pattern=re.compile(
            r"\b(verify your account|account suspended|urgent action|click here immediately|confirm password|reset now|unusual login)\b",
            re.IGNORECASE,
        ),
        weight=38,
        reason_en="Uses artificial urgency to pressure you into entering login credentials.",
        reason_bn="জরুরি অবস্থার ভয় দেখিয়ে পাসওয়ার্ড বা লগইন তথ্য নেওয়ার চেষ্টা করছে।",
    ),
    SignalRule(
        category="phishing_scam",
        pattern=re.compile(
            r"\b(free nitro|free robux|won a prize|claim reward|gift card|send otp|share pin|bkash pin|nagad pin|otp de|pin de|tk patha)\b",
            re.IGNORECASE,
        ),
        weight=45,
        reason_en="Offers unrealistic free rewards or asks for sensitive OTP/PIN codes.",
        reason_bn="অবাস্তব ফ্রি পুরস্কারের লোভ দেখাচ্ছে অথবা গোপন OTP/PIN চাচ্ছে।",
    ),
    # Coercion, Grooming & Sextortion
    SignalRule(
        category="coercion_grooming",
        pattern=re.compile(
            r"\b(don't tell your parents|keep this secret|just between us|delete this chat|move to telegram|snap me privately|kauke bolbi na|gopon rakh)\b",
            re.IGNORECASE,
        ),
        weight=46,
        reason_en="Asks for secrecy or tries to move the conversation off monitored platforms.",
        reason_bn="গোপন রাখতে বলছে বা অভিভাবকদের জানাতে নিষেধ করছে—যা গ্রুমিংয়ের বড় লক্ষণ।",
    ),
    SignalRule(
        category="coercion_grooming",
        pattern=re.compile(
            r"\b(send a pic|send photos|send nudes|chobi patha|pic patha|chobi de|or i will leak|or else i tell everyone|you owe me|prove you trust me)\b",
            re.IGNORECASE,
        ),
        weight=55,
        reason_en="Uses emotional pressure, blackmail, or coercion for private images or favors.",
        reason_bn="ব্যক্তিগত ছবি বা কাজের জন্য মানসিক চাপ, ব্ল্যাকমেইল বা ভয় দেখাচ্ছে।",
    ),
    # Misinformation & Manipulation Bait
    SignalRule(
        category="misinfo_deepfake",
        pattern=re.compile(
            r"\b(is this you in the video|leaked video of you|shocking truth|forward to 10|share before deleted)\b",
            re.IGNORECASE,
        ),
        weight=35,
        reason_en="Uses curiosity/fear clickbait typical of account-stealing links or fake media.",
        reason_bn="ভয় বা কৌতূহল জাগানো ক্লিকবেইট ব্যবহার করেছে, যা প্রায়ই অ্যাকাউন্ট হ্যাকিং লিংকে নিয়ে যায়।",
    ),
)

_URL_RE = re.compile(r"https?://[^\s]+|(?:www\.)?[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?")
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "ow.ly"}
_SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".zip", ".mov")
_LOOKALIKE_TOKENS = ("paypa1", "g00gle", "instagrarn", "rob1ox", "discrod", "disc0rd", "faceb00k", "micros0ft")
_PHISH_URL_WORDS = ("login", "verify", "secure", "update", "nitro", "robux", "claim", "gift", "account", "auth")


def _inspect_urls(text: str, language: LanguageCode = "en") -> tuple[int, list[EvidenceFlag]]:
    """Inspect embedded URLs for phishing, homograph Punycode, @-masking, and subdomain spoofing."""
    flags: list[EvidenceFlag] = []
    score = 0

    def _msg(en: str, bn: str) -> str:
        return bn if language == "bn" else en

    for raw_url in _URL_RE.findall(text):
        normalized = raw_url if raw_url.startswith(("http://", "https://")) else f"http://{raw_url}"
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        netloc = (parsed.netloc or "").lower()
        if not host:
            continue

        if "@" in netloc:
            score += 48
            flags.append(
                EvidenceFlag(
                    category="phishing_scam",
                    reason=_msg(
                        "Uses '@' inside the URL to disguise the true destination domain.",
                        "আসল ডোমেইন লুকাতে URL-এর ভেতর '@' চিহ্ন ব্যবহার করা হয়েছে।",
                    ),
                    matched_clue=netloc[:60],
                )
            )
        if "xn--" in host:
            score += 40
            flags.append(
                EvidenceFlag(
                    category="phishing_scam",
                    reason=_msg(
                        "Uses Punycode (xn--) characters that can spoof legitimate brand domains.",
                        "Punycode (xn--) অক্ষর ব্যবহার করে আসল ব্র্যান্ডের মতো নকল ডোমেইন বানানো হয়েছে।",
                    ),
                    matched_clue=host,
                )
            )
        if len(host.split(".")) >= 4 and not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            score += 24
            flags.append(
                EvidenceFlag(
                    category="phishing_scam",
                    reason=_msg(
                        "Uses excessive stacked subdomains to mimic a trusted service.",
                        "বিশ্বস্ত সাইটের মতো দেখাতে অতিরিক্ত সাবডোমেইন ব্যবহার করা হয়েছে।",
                    ),
                    matched_clue=host,
                )
            )
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            score += 45
            flags.append(
                EvidenceFlag(
                    category="phishing_scam",
                    reason=_msg(
                        "Uses a raw IP address instead of a verified domain name.",
                        "যাচাইকৃত ডোমেইন নামের বদলে সরাসরি IP অ্যাড্রেস ব্যবহার করা হয়েছে।",
                    ),
                    matched_clue=host,
                )
            )
        if host in _SHORTENERS:
            score += 22
            flags.append(
                EvidenceFlag(
                    category="phishing_scam",
                    reason=_msg(
                        "Uses a shortened URL that hides the final destination.",
                        "চূড়ান্ত ওয়েবসাইট লুকাতে URL শর্টনার ব্যবহার করা হয়েছে।",
                    ),
                    matched_clue=host,
                )
            )
        if host.endswith(_SUSPICIOUS_TLDS):
            score += 24
            flags.append(
                EvidenceFlag(
                    category="phishing_scam",
                    reason=_msg(
                        "Uses a high-risk top-level domain often abused in temporary scam sites.",
                        "অস্থায়ী স্ক্যাম সাইটে ব্যবহৃত ঝুঁকিপূর্ণ ডোমেইন এক্সটেনশন রয়েছে।",
                    ),
                    matched_clue=host,
                )
            )
        if any(token in host for token in _LOOKALIKE_TOKENS):
            score += 50
            flags.append(
                EvidenceFlag(
                    category="phishing_scam",
                    reason=_msg(
                        "Domain appears to impersonate a popular brand using lookalike characters.",
                        "দেখতে জনপ্রিয় ব্র্যান্ডের মতো হলেও অক্ষর বদলে ছদ্মবেশ নেওয়া ডোমেইন।",
                    ),
                    matched_clue=host,
                )
            )
        full_lower = normalized.lower()
        matched_words = [w for w in _PHISH_URL_WORDS if w in full_lower]
        if matched_words and (host.endswith(_SUSPICIOUS_TLDS) or host in _SHORTENERS or "-" in host):
            score += 22
            flags.append(
                EvidenceFlag(
                    category="phishing_scam",
                    reason=_msg(
                        "Suspicious domain combined with credential or giveaway keywords in URL.",
                        "সন্দেহজনক ডোমেইনের সাথে লগইন বা ফ্রি পুরস্কারের শব্দ যুক্ত আছে।",
                    ),
                    matched_clue=f"{host} ({', '.join(matched_words[:3])})",
                )
            )
        if raw_url.lower().startswith("http://") and any(w in full_lower for w in ("login", "verify", "pass")):
            score += 20
            flags.append(
                EvidenceFlag(
                    category="phishing_scam",
                    reason=_msg(
                        "Unencrypted HTTP link requesting login or verification.",
                        "অনিরাপদ HTTP লিংকের মাধ্যমে লগইন বা ভেরিফিকেশন চাওয়া হচ্ছে।",
                    ),
                    matched_clue=raw_url[:60],
                )
            )

    return min(score, 95), flags


def _score_to_severity(score: int) -> SeverityLevel:
    """Map numeric risk score (0-100) to severity tier."""
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "moderate"
    if score >= 12:
        return "low"
    return "safe"


def _build_localized_guidance(
    primary_category: str,
    severity: SeverityLevel,
    language: LanguageCode,
) -> tuple[str, list[ReplyOption], list[str]]:
    """Build empowering, non-victim-blaming summary, replies, and action steps."""
    if severity == "safe":
        if language == "bn":
            return (
                "এই বার্তা বা লিংকে বড় কোনো অনলাইন ঝুঁকির লক্ষণ পাওয়া যায়নি। তবুও অচেনা কারো সাথে ব্যক্তিগত তথ্য বা পাসওয়ার্ড শেয়ার না করাই নিরাপদ।",
                [
                    ReplyOption(
                        style="friendly",
                        title="স্বাভাবিক ও নিরাপদ উত্তর",
                        text="ধন্যবাদ! আমি বিষয়টি দেখছি, তবে ব্যক্তিগত কোনো তথ্য বা লিংক যাচাই না করে শেয়ার করব না।",
                    )
                ],
                [
                    "অচেনা সেন্ডার হলে প্রোফাইল ও ডোমেইন নাম ভালোভাবে যাচাই করুন।",
                    "কখনোই OTP, পাসওয়ার্ড বা ব্যক্তিগত ছবি শেয়ার করবেন না।",
                ],
            )
        return (
            "No major cyber-safety red flags were detected here. Still, stay cautious with unknown senders and never share private credentials.",
            [
                ReplyOption(
                    style="friendly",
                    title="Safe Polite Reply",
                    text="Thanks for reaching out! I'm keeping my personal info private, so let's keep things straightforward.",
                )
            ],
            [
                "Double-check the sender's profile if you don't know them in real life.",
                "Never share passwords, OTP codes, or private photos online.",
            ],
        )

    templates: dict[str, dict[LanguageCode, dict[str, Any]]] = {
        "cyberbullying": {
            "bn": {
                "summary": "এতে সাইবারবুলিং বা মানসিক আঘাত করার মতো আচরণ শনাক্ত হয়েছে। মনে রাখবেন—এটি আপনার দোষ নয়, এবং আপনাকে এসব সহ্য করতে হবে না।",
                "replies": [
                    ReplyOption(
                        style="boundary",
                        title="দৃঢ় ও শান্ত সীমা নির্ধারণ",
                        text="এই ধরনের কথা আমার কাছে গ্রহণযোগ্য নয়। আমি আর এই আলোচনায় থাকছি না।",
                    ),
                    ReplyOption(
                        style="deescalate",
                        title="উত্তর না দিয়ে ব্লক নীতি",
                        text="(কোনো উত্তর না দিয়ে সরাসরি স্ক্রিনশট সেভ করুন, অ্যাকাউন্টটি ব্লক করুন এবং রিপোর্ট করুন।)",
                    ),
                    ReplyOption(
                        style="report",
                        title="অভিভাবক/শিক্ষককে জানানোর খসড়া",
                        text="আমি অনলাইনে একটি হয়রানিমূলক মেসেজ পেয়েছি যা আমাকে অস্বস্তিতে ফেলেছে। প্রমাণ হিসেবে স্ক্রিনশট রেখেছি—আপনি কি আমাকে এটি রিপোর্ট করতে সাহায্য করবেন?",
                    ),
                ],
                "steps": [
                    "আবেগের বশে পাল্টা তর্কে জড়াবেন না—এতে আক্রমণকারী আরও উৎসাহ পায়।",
                    "তারিখ ও ইউজারনেমসহ মেসেজের স্ক্রিনশট সংরক্ষণ করুন।",
                    "প্ল্যাটফর্মে গিয়ে ইউজারকে Block ও Report করুন।",
                    "বিশ্বস্ত কোনো বড় মানুষ (মা-বাবা, শিক্ষক বা কাউন্সেলর)-কে জানান।",
                ],
            },
            "en": {
                "summary": "Signals of cyberbullying or targeted harassment were detected. Remember: this is never your fault, and you do not have to tolerate abuse.",
                "replies": [
                    ReplyOption(
                        style="boundary",
                        title="Calm Boundary",
                        text="Speaking to me like that is not okay. I am stepping away from this conversation.",
                    ),
                    ReplyOption(
                        style="deescalate",
                        title="No-Contact Strategy",
                        text="(No reply needed—save a screenshot for evidence, then mute, block, and report the account.)",
                    ),
                    ReplyOption(
                        style="report",
                        title="Trusted Adult Report Draft",
                        text="Someone sent me a hurtful/harassing message online and I feel uncomfortable. I saved screenshots—can you help me report and block them safely?",
                    ),
                ],
                "steps": [
                    "Do not retaliate or argue back—harassers often look for a reaction.",
                    "Take screenshots showing the message, username, and timestamp.",
                    "Use the platform's Block and Report tools immediately.",
                    "Share what happened with a parent, guardian, teacher, or trusted adult.",
                ],
            },
        },
        "phishing_scam": {
            "bn": {
                "summary": "এটি ফিশিং বা প্রতারণামূলক ফাঁদ হওয়ার উচ্চ ঝুঁকি রয়েছে। তাড়াহুড়ো বা লোভ দেখিয়ে আপনার পাসওয়ার্ড, OTP বা অ্যাকাউন্ট হাতিয়ে নেওয়ার চেষ্টা হতে পারে।",
                "replies": [
                    ReplyOption(
                        style="boundary",
                        title="যাচাই না করে প্রত্যাখ্যান",
                        text="আমি কোনো আনভেরিফায়েড লিংকে ক্লিক করি না এবং কারো সাথে OTP বা অ্যাকাউন্ট তথ্য শেয়ার করি না।",
                    ),
                    ReplyOption(
                        style="report",
                        title="অভিভাবক/আইটি সাপোর্টে জানানোর খসড়া",
                        text="আমি একটি সন্দেহজনক লিংক বা পুরস্কারের মেসেজ পেয়েছি যা পাসওয়ার্ড/OTP চাইছে। আমি লিংকে ক্লিক করিনি—দয়া করে অ্যাকাউন্ট নিরাপদ আছে কিনা দেখতে সাহায্য করবেন?",
                    ),
                ],
                "steps": [
                    "লিংকটিতে একদমই ক্লিক করবেন না এবং কোনো পাসওয়ার্ড বা OTP দেবেন না।",
                    "সন্দেহ হলে নিজে থেকে অফিশিয়াল অ্যাপ বা ওয়েবসাইটে ঢুকে যাচাই করুন।",
                    "ইতিমধ্যে ক্লিক করে থাকলে সাথে সাথে পাসওয়ার্ড বদলান এবং Two-Factor Authentication (2FA) চালু করুন।",
                    "মেসেজটি স্ক্যাম/স্প্যাম হিসেবে রিপোর্ট করে ডিলিট করুন।",
                ],
            },
            "en": {
                "summary": "High likelihood of a phishing link or scam. It uses artificial urgency or bait to steal credentials, OTPs, or account access.",
                "replies": [
                    ReplyOption(
                        style="boundary",
                        title="Zero-Click Refusal",
                        text="I do not click unverified links or share verification codes or login details.",
                    ),
                    ReplyOption(
                        style="report",
                        title="Trusted Adult / Support Alert",
                        text="I received a suspicious link or giveaway message asking for account verification. I didn't enter my info—can we check my account security settings together?",
                    ),
                ],
                "steps": [
                    "Do NOT click the link or enter passwords, PINs, or OTP codes.",
                    "Check account alerts only by opening the official app or typing the real website yourself.",
                    "If you already clicked or typed anything, change your password right away and enable 2FA.",
                    "Report the message as phishing/spam and block the sender.",
                ],
            },
        },
        "coercion_grooming": {
            "bn": {
                "summary": "সতর্কতা: এতে গোপনীয়তা, মানসিক চাপ, গ্রুমিং বা ব্ল্যাকমেইলের মারাত্মক লক্ষণ পাওয়া গেছে। কেউ আপনাকে গোপন রাখতে বা ছবি পাঠাতে চাপ দিলে তাৎক্ষণিকভাবে থামুন—দায় সম্পূর্ণভাবে সেই ব্যক্তির, আপনার নয়।",
                "replies": [
                    ReplyOption(
                        style="boundary",
                        title="স্পষ্ট না বলা",
                        text="আমি ব্যক্তিগত কোনো ছবি পাঠাব না এবং কোনো গোপন চ্যাটে যাব না। আমাকে আর মেসেজ দেবেন না।",
                    ),
                    ReplyOption(
                        style="report",
                        title="বিশ্বস্ত বড়দের সাহায্য চাওয়ার বার্তা",
                        text="অনলাইনে একজন আমাকে গোপন রাখতে ও ব্যক্তিগত ছবি/তথ্য দিতে চাপ দিচ্ছে বা ভয় দেখাচ্ছে। আমি খুব চাপে আছি—দয়া করে আমাকে এখনই সাহায্য করুন।",
                    ),
                ],
                "steps": [
                    "কারো চাপে বা ভয়ে কখনোই ছবি, টাকা বা ব্যক্তিগত তথ্য পাঠাবেন না—চাপ দিলে ব্ল্যাকমেইল বাড়ে, কমে না।",
                    "সমস্ত চ্যাটের স্ক্রিনশট ও প্রোফাইল লিংক সংরক্ষণ করুন।",
                    "অ্যাকাউন্টটি ব্লক করুন এবং সাথে সাথে মা-বাবা, শিক্ষক বা চাইল্ড হেল্পলাইনে (বাংলাদেশে ১০৯৮ বা ৯৯৯) জানান।",
                    "যদি কোনো ছবি নিয়ে হুমকি দেয়, তবে Take It Down (takeitdown.ncmec.org) বা জাতীয় হেল্পলাইনের সহায়তা নিন।",
                ],
            },
            "en": {
                "summary": "Warning: Serious signs of coercion, grooming, or sextortion detected. Never give in to demands for secrecy or private photos—you are NOT to blame, and help is available right now.",
                "replies": [
                    ReplyOption(
                        style="boundary",
                        title="Firm Refusal",
                        text="No. I will not share private images, move to private apps, or keep secrets. Do not contact me again.",
                    ),
                    ReplyOption(
                        style="report",
                        title="Immediate Help Request",
                        text="Someone online is pressuring or threatening me for private photos/information and telling me to keep it secret. I need help handling this safely right now.",
                    ),
                ],
                "steps": [
                    "STOP all contact immediately—never send photos, money, or favors, even under threat.",
                    "Save screenshots of every threat and the sender's profile URL before blocking.",
                    "Tell a trusted adult (parent, counselor, teacher) or contact a helpline immediately.",
                    "If private images are involved, use Take It Down (takeitdown.ncmec.org) to help prevent sharing.",
                ],
            },
        },
        "misinfo_deepfake": {
            "bn": {
                "summary": "এতে বিভ্রান্তিকর ক্লিকবেইট বা ভুয়া তথ্যের লক্ষণ রয়েছে। এ ধরনের বার্তা আতঙ্ক বা কৌতূহল তৈরি করে ক্ষতিকর লিংকে ক্লিক করাতে চায়।",
                "replies": [
                    ReplyOption(
                        style="boundary",
                        title="যাচাই ছাড়া ফরোয়ার্ড না করা",
                        text="আমি বিশ্বস্ত উৎস থেকে যাচাই না করে এ ধরনের কোনো লিংক খুলি না বা ফরোয়ার্ড করি না।",
                    ),
                ],
                "steps": [
                    "আতঙ্কিত হয়ে লিংকে ক্লিক করবেন না বা অন্যদের ফরোয়ার্ড করবেন না।",
                    "বিশ্বস্ত সংবাদমাধ্যম বা অফিশিয়াল সূত্র থেকে তথ্যটি যাচাই করুন।",
                ],
            },
            "en": {
                "summary": "Shows signs of manipulation bait or viral misinformation designed to trigger panic or curiosity clicks.",
                "replies": [
                    ReplyOption(
                        style="boundary",
                        title="Fact-Check Pause",
                        text="I don't click viral 'is this you' links or forward unverified claims without checking trusted sources.",
                    ),
                ],
                "steps": [
                    "Pause before clicking—fear and urgency are common social-engineering triggers.",
                    "Verify the claim independently using reliable sources before sharing.",
                ],
            },
        },
    }

    selected = templates.get(primary_category, templates["cyberbullying"])[language]
    return selected["summary"], selected["replies"], selected["steps"]


def _apply_sender_context(
    sender_context: SenderContext,
    category_totals: dict[str, int],
    evidence: list[EvidenceFlag],
    language: LanguageCode,
) -> None:
    """Calibrate risk scores when threat signals appear under higher-risk sender contexts."""
    if sender_context == "claimed_support" and category_totals["phishing_scam"] > 0:
        category_totals["phishing_scam"] = min(100, category_totals["phishing_scam"] + 20)
        evidence.append(
            EvidenceFlag(
                category=_CATEGORY_META["phishing_scam"][language],
                reason=(
                    "ভুয়া সাপোর্ট বা মডারেটর সেজে লিংক/তথ্য চাওয়া অ্যাকাউন্ট হ্যাকিংয়ের বড় লক্ষণ।"
                    if language == "bn"
                    else "Claimed support/admin asking for verification or links is a classic impersonation scam."
                ),
                matched_clue="Context: Claimed Support",
            )
        )
    elif sender_context == "unknown_stranger" and (
        category_totals["coercion_grooming"] > 0 or category_totals["phishing_scam"] > 0
    ):
        if category_totals["coercion_grooming"] > 0:
            category_totals["coercion_grooming"] = min(100, category_totals["coercion_grooming"] + 12)
        if category_totals["phishing_scam"] > 0:
            category_totals["phishing_scam"] = min(100, category_totals["phishing_scam"] + 10)
        evidence.append(
            EvidenceFlag(
                category=_CATEGORY_META["coercion_grooming"][language],
                reason=(
                    "অচেনা বা নতুন অ্যাকাউন্ট থেকে গোপনীয়তা বা সন্দেহজনক লিংক আসা ঝুঁকি আরও বাড়িয়ে দেয়।"
                    if language == "bn"
                    else "Pressure or suspicious links from an unknown stranger significantly increases safety risk."
                ),
                matched_clue="Context: Unknown Stranger",
            )
        )
    elif sender_context == "group_chat" and (
        category_totals["cyberbullying"] > 0 or category_totals["misinfo_deepfake"] > 0
    ):
        if category_totals["cyberbullying"] > 0:
            category_totals["cyberbullying"] = min(100, category_totals["cyberbullying"] + 10)
        if category_totals["misinfo_deepfake"] > 0:
            category_totals["misinfo_deepfake"] = min(100, category_totals["misinfo_deepfake"] + 10)
        evidence.append(
            EvidenceFlag(
                category=_CATEGORY_META["cyberbullying"][language],
                reason=(
                    "গ্রুপ চ্যাটে অপমান বা ভুয়া ভিডিও লিংক দ্রুত ছড়িয়ে পড়ার ঝুঁকি থাকে।"
                    if language == "bn"
                    else "Public or group-chat humiliation and viral bait carry higher social-spread impact."
                ),
                matched_clue="Context: Group Chat",
            )
        )


def _analyze_locally(
    content: str,
    redacted_text: str,
    pii_types: list[str],
    language: LanguageCode,
    sender_context: SenderContext,
) -> AnalyzeResponse:
    """Run deterministic, explainable local heuristic risk analysis."""
    category_totals: dict[str, int] = {k: 0 for k in _CATEGORY_META}
    evidence: list[EvidenceFlag] = []

    for rule in _SIGNAL_RULES:
        match = rule.pattern.search(content)
        if match:
            category_totals[rule.category] = min(100, category_totals[rule.category] + rule.weight)
            evidence.append(
                EvidenceFlag(
                    category=_CATEGORY_META[rule.category][language],
                    reason=rule.reason_bn if language == "bn" else rule.reason_en,
                    matched_clue=match.group(0),
                )
            )

    url_score, url_flags = _inspect_urls(content, language)
    if url_score > 0:
        category_totals["phishing_scam"] = min(100, category_totals["phishing_scam"] + url_score)
        for flag in url_flags:
            evidence.append(
                EvidenceFlag(
                    category=_CATEGORY_META["phishing_scam"][language],
                    reason=flag.reason,
                    matched_clue=flag.matched_clue,
                )
            )

    # All-caps shouting bonus if combined with other signals
    letters = [c for c in content if c.isalpha()]
    if len(letters) >= 12 and sum(1 for c in letters if c.isupper()) / len(letters) > 0.7:
        category_totals["cyberbullying"] = min(100, category_totals["cyberbullying"] + 15)
        evidence.append(
            EvidenceFlag(
                category=_CATEGORY_META["cyberbullying"][language],
                reason=(
                    "বেশি মাত্রায় বড় হাতের অক্ষর (ALL CAPS) ব্যবহার করে আক্রমণাত্মক চাপ সৃষ্টি করা হয়েছে।"
                    if language == "bn"
                    else "Heavy use of ALL CAPS, often used for intimidation or shouting."
                ),
                matched_clue="ALL CAPS",
            )
        )

    _apply_sender_context(sender_context, category_totals, evidence, language)

    primary_cat = max(category_totals, key=lambda k: category_totals[k])
    overall_score = category_totals[primary_cat]
    if overall_score == 0:
        primary_cat = "safe"

    severity = _score_to_severity(overall_score)
    summary, replies, checklist = _build_localized_guidance(primary_cat, severity, language)

    categories = [
        CategoryScore(key=key, label=_CATEGORY_META[key][language], score=category_totals[key])
        for key in _CATEGORY_META
    ]

    return AnalyzeResponse(
        risk_score=overall_score,
        severity=severity,
        primary_category=primary_cat,
        sender_context=sender_context,
        summary=summary,
        redacted_preview=redacted_text,
        pii_redacted_types=pii_types,
        categories=categories,
        evidence_flags=evidence,
        safe_replies=replies,
        action_checklist=checklist,
        analysis_mode="local_explainable",
    )


def _analyze_with_gemini(
    redacted_text: str,
    pii_types: list[str],
    language: LanguageCode,
    sender_context: SenderContext,
    local_baseline: AnalyzeResponse,
) -> AnalyzeResponse | None:
    """Optionally enrich analysis via Google Gemini using ONLY PII-redacted text."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None

    try:
        from google import genai
        from google.genai import types

        model_name = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
        client = genai.Client(api_key=api_key)
        lang_label = "Bengali (Bangla)" if language == "bn" else "English"

        prompt = (
            "You are CyberShield Teen, an ethical, trauma-informed digital safety AI assistant for teenagers.\n"
            f"Respond ONLY in valid JSON with explanations written in {lang_label}.\n"
            f"Sender context selected by the teen: {sender_context}.\n"
            "Analyze the PII-redacted message/link below for: cyberbullying, phishing_scam, coercion_grooming, misinfo_deepfake.\n"
            "Be non-judgmental, never blame the teen, and explain clearly WHY any risk was flagged.\n"
            "JSON schema:\n"
            "{\n"
            '  "risk_score": <int 0..100>,\n'
            '  "primary_category": "<cyberbullying|phishing_scam|coercion_grooming|misinfo_deepfake|safe>",\n'
            '  "summary": "<2-3 clear empathetic sentences>",\n'
            '  "category_scores": {"cyberbullying": <int>, "phishing_scam": <int>, "coercion_grooming": <int>, "misinfo_deepfake": <int>},\n'
            '  "evidence_flags": [{"category": "<label>", "reason": "<why>", "matched_clue": "<short clue>"}],\n'
            '  "safe_replies": [{"style": "<boundary|deescalate|report|friendly>", "title": "<title>", "text": "<reply text>"}],\n'
            '  "action_checklist": ["<step 1>", "<step 2>", "<step 3>"]\n'
            "}\n\n"
            f"PII-REDACTED INPUT:\n{redacted_text}"
        )

        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                temperature=0.2,
            ),
        )
        data = json.loads(response.text or "{}")
        llm_score = max(0, min(100, int(data.get("risk_score", local_baseline.risk_score))))
        # Safety guardrail: never let LLM score drop below severe deterministic detections
        final_score = max(llm_score, local_baseline.risk_score if local_baseline.risk_score >= 55 else llm_score)
        primary_cat = str(data.get("primary_category", local_baseline.primary_category))
        if primary_cat not in (*_CATEGORY_META.keys(), "safe"):
            primary_cat = local_baseline.primary_category

        raw_cats = data.get("category_scores", {})
        categories = [
            CategoryScore(
                key=key,
                label=_CATEGORY_META[key][language],
                score=max(0, min(100, int(raw_cats.get(key, next((c.score for c in local_baseline.categories if c.key == key), 0))))),
            )
            for key in _CATEGORY_META
        ]

        flags = [
            EvidenceFlag(
                category=str(item.get("category", "Safety Signal")),
                reason=str(item.get("reason", "")),
                matched_clue=str(item.get("matched_clue", ""))[:80],
            )
            for item in data.get("evidence_flags", [])[:6]
            if item.get("reason")
        ] or local_baseline.evidence_flags

        replies = [
            ReplyOption(
                style=str(item.get("style", "boundary")),
                title=str(item.get("title", "Safe Reply")),
                text=str(item.get("text", "")),
            )
            for item in data.get("safe_replies", [])[:3]
            if item.get("text")
        ] or local_baseline.safe_replies

        checklist = [str(s) for s in data.get("action_checklist", [])[:5] if str(s).strip()] or local_baseline.action_checklist

        return AnalyzeResponse(
            risk_score=final_score,
            severity=_score_to_severity(final_score),
            primary_category=primary_cat,
            sender_context=sender_context,
            summary=str(data.get("summary") or local_baseline.summary),
            redacted_preview=redacted_text,
            pii_redacted_types=pii_types,
            categories=categories,
            evidence_flags=flags,
            safe_replies=replies,
            action_checklist=checklist,
            analysis_mode="gemini",
        )
    except Exception:
        return None


def analyze_content(
    content: str,
    language: LanguageCode = "en",
    sender_context: SenderContext = "unknown_stranger",
) -> AnalyzeResponse:
    """Analyze a message or URL with PII redaction, optional Gemini AI, and local explainable fallback."""
    redacted_text, pii_types = redact_pii(content.strip())
    local_result = _analyze_locally(content.strip(), redacted_text, pii_types, language, sender_context)
    gemini_result = _analyze_with_gemini(redacted_text, pii_types, language, sender_context, local_result)
    return gemini_result or local_result

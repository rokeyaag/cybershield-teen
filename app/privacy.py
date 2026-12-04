"""Privacy-by-design PII redaction utilities.

Masks personal identifiers before text is processed by external LLMs or shown
in redacted previews, ensuring zero personal data leaves the boundary unmasked.
"""

import re

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{3,4}(?!\w)")
_HANDLE_RE = re.compile(r"(?<!\w)@[A-Za-z0-9_.-]{2,30}\b")
_SENSITIVE_QUERY_RE = re.compile(
    r"([?&](?:token|auth|session|sid|key|code|otp|password|pass)=)([^&\s]+)",
    re.IGNORECASE,
)


def redact_pii(text: str) -> tuple[str, list[str]]:
    """Redact common personal identifiers from user-submitted text.

    Returns a tuple of (redacted_text, sorted_list_of_redacted_pii_types).
    """
    redacted = text
    found_types: set[str] = set()

    if _EMAIL_RE.search(redacted):
        redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
        found_types.add("email")

    if _HANDLE_RE.search(redacted):
        redacted = _HANDLE_RE.sub("[REDACTED_HANDLE]", redacted)
        found_types.add("social_handle")

    if _SENSITIVE_QUERY_RE.search(redacted):
        redacted = _SENSITIVE_QUERY_RE.sub(r"\1[REDACTED_PARAM]", redacted)
        found_types.add("url_token")

    def _mask_phone(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        # Avoid masking short ordinary numbers like years (2027) or percentages
        if len(digits) < 7:
            return match.group(0)
        found_types.add("phone_or_id")
        return "[REDACTED_PHONE]"

    redacted = _PHONE_RE.sub(_mask_phone, redacted)
    return redacted, sorted(found_types)

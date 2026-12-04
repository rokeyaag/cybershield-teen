"""Unit and endpoint integration tests for CyberShield Teen."""

import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from pydantic import ValidationError

from app.main import (
    analyze_endpoint,
    demo_presets,
    health_check,
    impact_endpoint,
    serve_home,
    wellness_endpoint,
)
from app.models import AnalyzeRequest, WellnessCheckRequest
from app.privacy import redact_pii


class TestPrivacyRedaction(unittest.TestCase):
    """Verify PII masking protects personal identifiers without over-masking."""

    def test_masks_email_phone_handle_and_token(self) -> None:
        raw = "Contact me at teen.user@example.com or @my_handle on +8801712345678 via https://evil.xyz/auth?token=secret123"
        redacted, types = redact_pii(raw)
        self.assertIn("[REDACTED_EMAIL]", redacted)
        self.assertIn("[REDACTED_HANDLE]", redacted)
        self.assertIn("[REDACTED_PHONE]", redacted)
        self.assertIn("token=[REDACTED_PARAM]", redacted)
        self.assertNotIn("teen.user@example.com", redacted)
        self.assertNotIn("secret123", redacted)
        self.assertEqual(types, ["email", "phone_or_id", "social_handle", "url_token"])

    def test_preserves_short_ordinary_numbers(self) -> None:
        raw = "Science fair is in 2027 with 25 students."
        redacted, types = redact_pii(raw)
        self.assertEqual(redacted, raw)
        self.assertEqual(types, [])


class TestCyberShieldEndpoints(unittest.TestCase):
    """Verify FastAPI endpoint handlers, validation, and zero-PII SQLite persistence."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_metrics.db"
        os.environ["CYBERSHIELD_DB_PATH"] = str(self.db_path)
        os.environ.pop("GEMINI_API_KEY", None)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_health_presets_and_homepage_file(self) -> None:
        home_resp = serve_home()
        self.assertTrue(Path(home_resp.path).exists())
        html_text = Path(home_resp.path).read_text(encoding="utf-8")
        self.assertIn("CyberShield Teen", html_text)
        self.assertIn("quick-exit-btn", html_text)
        self.assertIn("download-brief-btn", html_text)
        self.assertIn("ethics-card", html_text)

        health = health_check()
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["ai_mode"], "local_explainable")

        presets = demo_presets()
        self.assertEqual(len(presets["presets"]), 4)

    def test_phishing_detection_and_zero_pii_storage(self) -> None:
        secret_phrase = "unique_teen_secret_message_xyz"
        req = AnalyzeRequest(
            content=f"URGENT: account suspended! Claim Free Nitro at http://disc0rd-gift.xyz/verify?token=abc999 {secret_phrase}",
            language="en",
        )
        data = analyze_endpoint(req)
        self.assertGreaterEqual(data.risk_score, 55)
        self.assertIn(data.severity, ("high", "critical"))
        self.assertEqual(data.primary_category, "phishing_scam")
        self.assertIn("url_token", data.pii_redacted_types)
        self.assertGreater(len(data.evidence_flags), 0)

        # Ensure SQLite stored ONLY aggregate metadata and never raw text or PII
        with closing(sqlite3.connect(self.db_path)) as conn:
            rows = conn.execute("SELECT primary_category, severity, risk_score FROM scan_events").fetchall()
            self.assertEqual(len(rows), 1)
            schema_cols = [r[1] for r in conn.execute("PRAGMA table_info(scan_events)").fetchall()]
            self.assertNotIn("content", schema_cols)
            self.assertNotIn("ip", schema_cols)

    def test_cyberbullying_and_bangla_localization(self) -> None:
        req = AnalyzeRequest(
            content="You are a worthless loser, nobody likes you at school.",
            language="bn",
        )
        data = analyze_endpoint(req)
        self.assertEqual(data.primary_category, "cyberbullying")
        self.assertGreaterEqual(data.risk_score, 30)
        self.assertTrue(any("সাইবারবুলিং" in c.label for c in data.categories))

    def test_confrontation_typo_and_pii_combo(self) -> None:
        req = AnalyzeRequest(
            content="how deair you, +110256478, love@email.com",
            language="en",
        )
        data = analyze_endpoint(req)
        self.assertEqual(data.primary_category, "cyberbullying")
        self.assertGreaterEqual(data.risk_score, 30)
        self.assertEqual(data.pii_redacted_types, ["email", "phone_or_id"])

    def test_violent_threat_is_critical(self) -> None:
        req = AnalyzeRequest(
            content="how deair you, +110256478, love@email.com, and i am killer and you are alert.",
            language="en",
        )
        data = analyze_endpoint(req)
        self.assertEqual(data.primary_category, "cyberbullying")
        self.assertGreaterEqual(data.risk_score, 80)
        self.assertEqual(data.severity, "critical")

    def test_coercion_grooming_detection(self) -> None:
        req = AnalyzeRequest(
            content="Keep this secret, don't tell your parents. Send a pic to prove you trust me.",
            language="en",
        )
        data = analyze_endpoint(req)
        self.assertEqual(data.primary_category, "coercion_grooming")
        self.assertGreaterEqual(data.risk_score, 80)
        self.assertEqual(data.severity, "critical")

    def test_safe_message_and_empty_validation(self) -> None:
        data = analyze_endpoint(
            AnalyzeRequest(
                content="Let's meet in the school library at 3pm for our math homework.",
                language="en",
            )
        )
        self.assertEqual(data.severity, "safe")
        self.assertEqual(data.risk_score, 0)

        with self.assertRaises(ValidationError):
            AnalyzeRequest(content="", language="en")

    def test_wellness_and_impact_endpoints(self) -> None:
        w_data = wellness_endpoint(
            WellnessCheckRequest(feeling="anxious", incident_type="cyberbullying", language="bn")
        )
        self.assertGreaterEqual(len(w_data.grounding_steps), 3)
        self.assertTrue(any("1098" in h.contact for h in w_data.helplines))

        analyze_endpoint(AnalyzeRequest(content="Free robux claim now at bit.ly/scam", language="en"))
        impact = impact_endpoint()
        self.assertEqual(impact.total_scans, 1)
        self.assertEqual(impact.threats_flagged, 1)

    def test_sender_context_and_advanced_url_forensics(self) -> None:
        # Claimed support impersonation boosts phishing score
        support_res = analyze_endpoint(
            AnalyzeRequest(
                content="Check https://login.discord.support.verify-account.com immediately.",
                sender_context="claimed_support",
                language="en",
            )
        )
        self.assertEqual(support_res.primary_category, "phishing_scam")
        self.assertEqual(support_res.sender_context, "claimed_support")
        self.assertTrue(any("Claimed Support" in f.matched_clue for f in support_res.evidence_flags))

        # Punycode and @-masking forensics
        homograph_res = analyze_endpoint(
            AnalyzeRequest(
                content="Open https://google.com@xn--pple-43d.com/login",
                sender_context="unknown_stranger",
                language="bn",
            )
        )
        self.assertEqual(homograph_res.primary_category, "phishing_scam")
        self.assertGreaterEqual(homograph_res.risk_score, 80)


if __name__ == "__main__":
    unittest.main()

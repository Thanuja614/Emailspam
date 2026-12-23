"""Risk scoring engine synthesizing ML predictions, phishing signals, URLs, headers, and attachments.

Crucially separates:
1. Statistical ML Model Confidence (how decisive the trained text classifier is on its own feature space)
2. Overall Security Certainty (holistic forensic confidence given available headers, links, and corroboration)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.ml.types import SpamInferenceResult
from app.services.email_parser import ParsedEmail
from app.services.phishing_detector import DetectedSignal, PhishingAssessment
from app.services.url_analyzer import UrlAssessmentResult


RISK_SAFE = "Safe / Low Risk"
RISK_SUSPICIOUS = "Suspicious / Medium Risk"
RISK_HIGH = "High Risk / Potential Phishing"


@dataclass(frozen=True)
class RiskAssessment:
    composite_risk_score: float
    risk_level: str
    security_certainty: str
    certainty_note: str
    executive_summary: str
    recommendations: list[str]
    reasons: list[str]


class RiskScoringEngine:
    """Transparent multi-signal scoring engine with deterministic high-severity safety overrides."""

    def score(
        self,
        *,
        parsed: ParsedEmail,
        ml_result: SpamInferenceResult,
        phishing: PhishingAssessment,
        url_result: UrlAssessmentResult,
        domain_policy: str | None = None,
    ) -> RiskAssessment:
        attachment_risk = max((att.risk_score for att in parsed.attachments), default=0.0)
        ml_spam_pct = round(ml_result.spam_probability * 100.0, 1) if ml_result.model_loaded else 0.0

        # Weighted baseline combines statistical text risk with static heuristic & forensic signals.
        if ml_result.model_loaded:
            weighted_score = (
                0.28 * ml_spam_pct
                + 0.30 * phishing.phishing_score
                + 0.22 * url_result.aggregate_url_risk
                + 0.10 * phishing.sender_risk_score
                + 0.10 * attachment_risk
            )
        else:
            # If ML weights are not yet trained, redistribute weight across static security engines
            # without fabricating any synthetic ML score.
            weighted_score = (
                0.42 * phishing.phishing_score
                + 0.32 * url_result.aggregate_url_risk
                + 0.14 * phishing.sender_risk_score
                + 0.12 * attachment_risk
            )

        # Deterministic escalation guardrails prevent dangerous technical threats from being diluted
        # by benign prose or absent spam vocabulary.
        has_exec_attachment = any(att.is_executable_risk for att in parsed.attachments)
        has_anchor_mismatch = any(u.has_anchor_mismatch for u in url_result.urls)
        has_brand_spoof_url = any(u.spoof_target_brand is not None for u in url_result.urls)
        has_dmarc_fail = parsed.auth_dmarc == "fail"
        has_critical_phish_cue = any(s.severity == "critical" for s in phishing.signals)

        override_reasons: list[str] = []
        floor_score = weighted_score

        # Critical threat guardrails prevent dangerous technical payloads from being masked
        # by polite language or low statistical spam scores.
        if has_exec_attachment:
            floor_score = max(floor_score, 78.0)
            override_reasons.append("Dangerous executable or double-extension attachment detected.")

        if domain_policy == "block":
            floor_score = max(floor_score, 88.0)
            override_reasons.append(
                f"Sender domain '{parsed.sender_domain}' matches administrator blocklist policy."
            )
        elif domain_policy == "allow" and not has_exec_attachment and not has_anchor_mismatch and parsed.auth_dmarc != "fail":
            # Allowlist slightly reduces benign text false-positive noise without hiding technical threats.
            floor_score = max(0.0, floor_score - 12.0)

        if has_anchor_mismatch and (has_critical_phish_cue or phishing.phishing_score >= 25.0):
            floor_score = max(floor_score, 80.0)
            override_reasons.append("Deceptive HTML anchor mismatch combined with phishing cues.")

        if has_dmarc_fail and (url_result.aggregate_url_risk >= 35.0 or phishing.phishing_score >= 30.0):
            floor_score = max(floor_score, 76.0)
            override_reasons.append("Explicit DMARC failure paired with suspicious links or social engineering.")

        if has_brand_spoof_url and has_critical_phish_cue:
            floor_score = max(floor_score, 75.0)
            override_reasons.append("Brand-impersonating URL paired with credential/BEC lure.")

        if phishing.phishing_score >= 65.0 or url_result.aggregate_url_risk >= 75.0:
            floor_score = max(floor_score, 68.0)

        # Strong ML spam probability alone warrants at least Medium Risk review.
        if ml_result.model_loaded and ml_spam_pct >= 80.0:
            floor_score = max(floor_score, 48.0)

        composite_score = min(100.0, round(floor_score, 1))

        # Thresholds align 1:1 with dashboard risk distribution buckets and UI badges.
        if composite_score >= 65.0:
            risk_level = RISK_HIGH
        elif composite_score >= 30.0:
            risk_level = RISK_SUSPICIOUS
        else:
            risk_level = RISK_SAFE

        certainty, certainty_note = self._evaluate_security_certainty(
            parsed=parsed,
            ml_result=ml_result,
            phishing=phishing,
            url_result=url_result,
            composite_score=composite_score,
            override_reasons=override_reasons,
        )

        reasons = self._compile_reasons(
            parsed=parsed,
            ml_result=ml_result,
            phishing=phishing,
            url_result=url_result,
            attachment_risk=attachment_risk,
            override_reasons=override_reasons,
        )
        recommendations = self._build_recommendations(
            risk_level=risk_level,
            has_exec_attachment=has_exec_attachment,
            has_urls=bool(url_result.urls),
            parsed=parsed,
        )
        summary = self._build_executive_summary(
            risk_level=risk_level,
            composite_score=composite_score,
            ml_result=ml_result,
            certainty=certainty,
            reasons=reasons,
        )

        return RiskAssessment(
            composite_risk_score=composite_score,
            risk_level=risk_level,
            security_certainty=certainty,
            certainty_note=certainty_note,
            executive_summary=summary,
            recommendations=recommendations,
            reasons=reasons,
        )

    @staticmethod
    def _evaluate_security_certainty(
        *,
        parsed: ParsedEmail,
        ml_result: SpamInferenceResult,
        phishing: PhishingAssessment,
        url_result: UrlAssessmentResult,
        composite_score: float,
        override_reasons: list[str],
    ) -> tuple[str, str]:
        """Distinguish statistical classifier confidence from actual security certainty."""
        headers_present = any(
            status != "absent" for status in (parsed.auth_spf, parsed.auth_dkim, parsed.auth_dmarc)
        )
        ml_says_legit = ml_result.model_loaded and ml_result.prediction_label == "legitimate"
        heuristics_high = (
            phishing.phishing_score >= 45.0
            or url_result.aggregate_url_risk >= 45.0
            or bool(override_reasons)
        )

        if ml_says_legit and heuristics_high:
            return (
                "Corroborated Override (Heuristic > ML)",
                f"Statistical ML model confidence ({ml_result.model_confidence:.1f}%) leaned legitimate based on text patterns, "
                "but static phishing, header, or URL indicators elevated security risk. Statistical text confidence does not imply safety.",
            )

        if not ml_result.model_loaded:
            return (
                "Heuristic Only (ML Untrained)",
                "ML spam classifier artifacts are not currently loaded; assessment relies solely on deterministic header, URL, attachment, and phishing rules.",
            )

        if parsed.source_type == "pasted_text" and not headers_present:
            return (
                "Moderate (Limited Header Context)",
                f"ML classifier statistical confidence is {ml_result.model_confidence:.1f}%, however pasted snippets lack full SMTP "
                "Authentication-Results (SPF/DKIM/DMARC) headers needed for cryptographic sender verification.",
            )

        if composite_score >= 65.0 and (ml_result.spam_probability >= 0.65 or heuristics_high):
            return (
                "High Security Certainty",
                f"Multiple independent layers (ML confidence {ml_result.model_confidence:.1f}% plus header/URL/phishing signals) corroborate elevated threat risk.",
            )

        if composite_score < 30.0 and headers_present and (
            parsed.auth_spf == "pass" and parsed.auth_dmarc == "pass"
        ):
            return (
                "High Security Certainty",
                f"ML confidence ({ml_result.model_confidence:.1f}%) aligns with verified SPF/DMARC headers and zero malicious URL/attachment indicators.",
            )

        return (
            "Moderate Security Certainty",
            f"ML statistical confidence is {ml_result.model_confidence:.1f}%. Always treat statistical predictions as decision support alongside manual sender verification.",
        )

    @staticmethod
    def _compile_reasons(
        *,
        parsed: ParsedEmail,
        ml_result: SpamInferenceResult,
        phishing: PhishingAssessment,
        url_result: UrlAssessmentResult,
        attachment_risk: float,
        override_reasons: list[str],
    ) -> list[str]:
        reasons: list[str] = list(override_reasons)

        if ml_result.model_loaded:
            reasons.append(
                f"ML classifier ({ml_result.model_name}) predicted '{ml_result.prediction_label}' "
                f"with {ml_result.spam_probability * 100:.1f}% spam probability (model confidence: {ml_result.model_confidence:.1f}%)."
            )

        for sig in sorted(phishing.signals, key=lambda s: s.weight, reverse=True)[:5]:
            reasons.append(f"[{sig.severity.upper()}] {sig.explanation} (Evidence: '{sig.matched_excerpt}')")

        for u in sorted(url_result.urls, key=lambda x: x.risk_score, reverse=True)[:3]:
            if u.risk_score >= 20.0:
                reasons.append(f"Suspicious URL {u.defanged_url} (risk {u.risk_score:.0f}/100): {u.reasons[0]}")

        if attachment_risk >= 20.0:
            for att in parsed.attachments:
                if att.risk_score >= 20.0:
                    reasons.append(f"Attachment '{att.filename}' flagged ({att.risk_score:.0f}/100): {att.risk_reason}")

        if not reasons:
            reasons.append("No spam patterns, phishing coercion cues, deceptive URLs, or unsafe attachments were detected.")
        return reasons

    @staticmethod
    def _build_recommendations(
        *,
        risk_level: str,
        has_exec_attachment: bool,
        has_urls: bool,
        parsed: ParsedEmail,
    ) -> list[str]:
        recs: list[str] = []
        if risk_level == RISK_HIGH:
            recs.append("Do NOT click links, enter credentials, or reply to this message.")
            recs.append("Quarantine or report the email to your security operations team immediately.")
            if has_exec_attachment:
                recs.append("Never open or extract the attached file; it carries high-risk executable or masquerading traits.")
            if parsed.auth_dmarc == "fail" or parsed.auth_spf == "fail":
                recs.append("Verify any purported request through an independent, known-good phone number or official portal.")
        elif risk_level == RISK_SUSPICIOUS:
            recs.append("Treat this message with caution and independently verify the sender before taking action.")
            if has_urls:
                recs.append("Navigate manually to the official service homepage instead of following embedded email links.")
            if parsed.source_type == "pasted_text":
                recs.append("Upload the full .eml file if available so SPF/DKIM/DMARC authentication headers can be inspected.")
        else:
            recs.append("No immediate threat indicators found; maintain normal caution before sharing sensitive data.")
            if parsed.attachments:
                recs.append("Confirm you were expecting any attached files before opening them locally.")
        return recs

    @staticmethod
    def _build_executive_summary(
        *,
        risk_level: str,
        composite_score: float,
        ml_result: SpamInferenceResult,
        certainty: str,
        reasons: list[str],
    ) -> str:
        lead = f"Assessment classified this email as {risk_level} ({composite_score:.1f}/100) under {certainty}."
        if ml_result.model_loaded:
            lead += f" ML spam classification: {ml_result.prediction_label} ({ml_result.spam_probability * 100:.1f}% probability)."
        if reasons:
            lead += f" Primary factor: {reasons[0]}"
        return lead

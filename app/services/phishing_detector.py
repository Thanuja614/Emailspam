"""Phishing, social engineering, brand impersonation, and header inconsistency engine."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import tldextract
from bs4 import BeautifulSoup

from app.services.email_parser import ParsedEmail
from app.services.text_preprocessor import TextPreprocessor


_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_BRAND_SENDER_RULES: dict[str, set[str]] = {
    "microsoft": {"microsoft.com", "microsoftonline.com", "office.com", "outlook.com", "live.com"},
    "office 365": {"microsoft.com", "microsoftonline.com", "office.com"},
    "google": {"google.com", "gmail.com"},
    "apple": {"apple.com", "icloud.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "chase": {"chase.com"},
    "bank of america": {"bankofamerica.com"},
    "wells fargo": {"wellsfargo.com"},
    "it helpdesk": set(),
    "hr department": set(),
    "payroll": set(),
}

# Social-engineering rules: (category, severity, indicator_name, weight, regex, explanation)
_PHISHING_RULES: tuple[tuple[str, str, str, float, re.Pattern[str], str], ...] = (
    (
        "urgency_coercion",
        "high",
        "account_suspension_threat",
        24.0,
        re.compile(
            r"\b(?:account\s+(?:will\s+be\s+|has\s+been\s+)?(?:suspended|terminated|locked|disabled|restricted|closed)|permanently\s+suspended|suspension\s+notice)\b",
            re.I,
        ),
        "Threatens imminent account suspension or termination to induce panic.",
    ),
    (
        "urgency_coercion",
        "medium",
        "deadline_countdown",
        15.0,
        re.compile(
            r"\b(?:within\s+(?:24|48|12|2)\s+hours?|expires?\s+(?:today|soon|shortly)|immediate\s+action\s+required|final\s+(?:notice|warning|reminder)|act\s+immediately)\b",
            re.I,
        ),
        "Applies artificial time pressure to discourage careful verification.",
    ),
    (
        "credential_harvesting",
        "critical",
        "password_or_mfa_request",
        32.0,
        re.compile(
            r"\b(?:verify\s+(?:your\s+)?(?:password|credentials?|identity|account|login)|confirm\s+your\s+password|one-?time\s+(?:mfa|otp|passcode|verification\s+code)|enter\s+your\s+(?:pin|ssn|password|mfa)|re-?authenticate\s+your\s+session)\b",
            re.I,
        ),
        "Directly solicits passwords, MFA/OTP codes, or sensitive authentication details.",
    ),
    (
        "credential_harvesting",
        "high",
        "unusual_signin_lure",
        20.0,
        re.compile(
            r"\b(?:unusual\s+sign-?in\s+activity|unauthorized\s+login\s+attempt|suspicious\s+activity\s+detected|security\s+alert\s+on\s+your\s+account)\b",
            re.I,
        ),
        "Uses security-alert pretext to lure the recipient into clicking a verification link.",
    ),
    (
        "bec_financial_fraud",
        "critical",
        "wire_or_giftcard_request",
        30.0,
        re.compile(
            r"\b(?:wire\s+transfer|urgent\s+invoice\s+payment|change\s+(?:of\s+)?bank\s+(?:account|details)|update\s+(?:direct\s+deposit|payroll\s+account)|purchase\s+gift\s+cards|confidential\s+task\s+for\s+me)\b",
            re.I,
        ),
        "Exhibits Business Email Compromise (BEC) financial diversion or gift-card fraud patterns.",
    ),
    (
        "fear_authority",
        "high",
        "legal_or_compliance_intimidation",
        20.0,
        re.compile(
            r"\b(?:legal\s+action|subpoena|tax\s+audit|compliance\s+violation|irs\s+notice|law\s+enforcement|disciplinary\s+action)\b",
            re.I,
        ),
        "Invokes legal, tax, or regulatory authority to coerce immediate compliance.",
    ),
    (
        "reward_lure",
        "medium",
        "prize_or_refund_lure",
        16.0,
        re.compile(
            r"\b(?:claim\s+your\s+(?:refund|reward|bonus|prize)|tax\s+refund\s+pending|crypto\s+airdrop|selected\s+winner|unclaimed\s+(?:package|funds))\b",
            re.I,
        ),
        "Promises unexpected refunds, rewards, or deliveries to bait interaction.",
    ),
)

_HIDDEN_CSS_RE = re.compile(
    r"(?i)(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|font-size\s*:\s*0(?:px|pt|em)?)"
)


@dataclass(frozen=True)
class DetectedSignal:
    category: str
    severity: str
    indicator_name: str
    matched_excerpt: str
    weight: float
    explanation: str


@dataclass(frozen=True)
class PhishingAssessment:
    phishing_score: float
    sender_risk_score: float
    signals: list[DetectedSignal] = field(default_factory=list)
    category_counts: dict[str, int] = field(default_factory=dict)


def _registered_domain(email_or_host: str) -> str:
    if not email_or_host:
        return ""
    host = email_or_host.rsplit("@", 1)[-1].strip().lower()
    if not host:
        return ""
    ext = _TLD_EXTRACTOR(host)
    return (ext.top_domain_under_public_suffix or host).lower()


class PhishingDetectorService:
    """Evaluates social engineering cues, sender anomalies, auth headers, and HTML deception."""

    def __init__(self, preprocessor: TextPreprocessor | None = None) -> None:
        self._prep = preprocessor or TextPreprocessor()

    def evaluate(self, parsed: ParsedEmail) -> PhishingAssessment:
        signals: list[DetectedSignal] = []

        # 1. Social-engineering prose analysis (subject + normalized plain/HTML text)
        clean_body, zw_count = self._prep.normalize_obfuscation(parsed.combined_body_text)
        clean_subject, subj_zw = self._prep.normalize_obfuscation(parsed.subject)
        full_text = f"{clean_subject}\n{clean_body}".strip()

        if zw_count + subj_zw >= 2:
            signals.append(
                DetectedSignal(
                    category="obfuscation",
                    severity="high",
                    indicator_name="zero_width_obfuscation",
                    matched_excerpt=f"{zw_count + subj_zw} invisible characters stripped",
                    weight=22.0,
                    explanation="Contains invisible zero-width Unicode characters commonly used to evade keyword filters.",
                )
            )

        for category, severity, name, weight, pattern, explanation in _PHISHING_RULES:
            match = pattern.search(full_text)
            if match:
                signals.append(
                    DetectedSignal(
                        category=category,
                        severity=severity,
                        indicator_name=name,
                        matched_excerpt=match.group(0).strip()[:160],
                        weight=weight,
                        explanation=explanation,
                    )
                )

        # 2. Sender consistency & authentication header analysis
        sender_signals = self._analyze_sender_and_headers(parsed)
        signals.extend(sender_signals)

        # 3. Deceptive HTML structural traps
        if parsed.html_body:
            signals.extend(self._analyze_html_deception(parsed.html_body))

        # Compute bounded category-saturated phishing score and sender anomaly score.
        sender_categories = {"sender_impersonation", "header_auth_failure", "sender_mismatch"}
        sender_raw = sum(sig.weight for sig in signals if sig.category in sender_categories)
        sender_risk_score = min(100.0, round(sender_raw, 1))

        # Cap single-category repetition while rewarding corroborating multi-category phishing cues.
        cat_totals: dict[str, float] = {}
        cat_counts: dict[str, int] = {}
        for sig in signals:
            cat_totals[sig.category] = cat_totals.get(sig.category, 0.0) + sig.weight
            cat_counts[sig.category] = cat_counts.get(sig.category, 0) + 1

        # Apply diminishing cap (max 45 per category) so multi-vector attacks rank highest.
        capped_total = sum(min(45.0, val) for val in cat_totals.values())
        phishing_score = min(100.0, round(capped_total, 1))

        return PhishingAssessment(
            phishing_score=phishing_score,
            sender_risk_score=sender_risk_score,
            signals=signals,
            category_counts=cat_counts,
        )

    def _analyze_sender_and_headers(self, parsed: ParsedEmail) -> list[DetectedSignal]:
        signals: list[DetectedSignal] = []
        sender_reg = _registered_domain(parsed.sender_domain or parsed.sender_email)
        reply_reg = _registered_domain(parsed.reply_to_email)
        return_reg = _registered_domain(parsed.return_path_email)

        # Display-name brand spoofing check (e.g. "Microsoft 365 Security" <x@unknown.example>)
        display_lower = parsed.sender_name.lower()
        if display_lower and sender_reg:
            for brand, official_domains in _BRAND_SENDER_RULES.items():
                if brand in display_lower:
                    if official_domains and sender_reg not in official_domains:
                        signals.append(
                            DetectedSignal(
                                category="sender_impersonation",
                                severity="critical",
                                indicator_name="display_name_brand_spoof",
                                matched_excerpt=f"{parsed.sender_name} <{parsed.sender_email}>",
                                weight=35.0,
                                explanation=f"Sender display name impersonates '{brand}' from non-official domain '{sender_reg}'.",
                            )
                        )
                        break

        # Cross-domain Reply-To hijacking check
        if sender_reg and reply_reg and sender_reg != reply_reg:
            signals.append(
                DetectedSignal(
                    category="sender_mismatch",
                    severity="high",
                    indicator_name="reply_to_domain_mismatch",
                    matched_excerpt=f"From={sender_reg} vs Reply-To={reply_reg}",
                    weight=24.0,
                    explanation="Replies are routed to a different registered domain than the visible From address.",
                )
            )

        # Return-Path divergence (common in spoofed envelopes vs legitimate ESP bounce domains)
        if sender_reg and return_reg and sender_reg != return_reg:
            signals.append(
                DetectedSignal(
                    category="sender_mismatch",
                    severity="medium",
                    indicator_name="return_path_mismatch",
                    matched_excerpt=f"From={sender_reg} vs Return-Path={return_reg}",
                    weight=12.0,
                    explanation="Envelope Return-Path domain differs from the From header domain.",
                )
            )

        # Explicit SPF / DKIM / DMARC failures
        for proto, status in (("SPF", parsed.auth_spf), ("DKIM", parsed.auth_dkim), ("DMARC", parsed.auth_dmarc)):
            if status in {"fail", "permerror"}:
                signals.append(
                    DetectedSignal(
                        category="header_auth_failure",
                        severity="critical" if proto == "DMARC" else "high",
                        indicator_name=f"{proto.lower()}_failed",
                        matched_excerpt=f"{proto}={status}",
                        weight=28.0 if proto == "DMARC" else 20.0,
                        explanation=f"Email authentication check {proto} explicitly failed ({status}), indicating potential spoofing.",
                    )
                )
            elif status == "softfail":
                signals.append(
                    DetectedSignal(
                        category="header_auth_failure",
                        severity="medium",
                        indicator_name=f"{proto.lower()}_softfail",
                        matched_excerpt=f"{proto}={status}",
                        weight=12.0,
                        explanation=f"{proto} returned softfail; sender host is not fully authorized for this domain.",
                    )
                )

        return signals

    @staticmethod
    def _analyze_html_deception(html_body: str) -> list[DetectedSignal]:
        signals: list[DetectedSignal] = []
        soup = BeautifulSoup(html_body[:150_000], "html.parser")

        # 1. Hidden text blocks used for Bayesian poisoning / filter evasion
        hidden_nodes = [
            tag for tag in soup.find_all(style=True) if _HIDDEN_CSS_RE.search(str(tag.get("style", "")))
        ]
        if hidden_nodes:
            sample = hidden_nodes[0].get_text(" ", strip=True)[:100] or "hidden CSS block"
            signals.append(
                DetectedSignal(
                    category="html_deception",
                    severity="high",
                    indicator_name="hidden_html_content",
                    matched_excerpt=sample,
                    weight=22.0,
                    explanation="Contains hidden HTML elements (display:none/opacity:0) often used to poison spam filters.",
                )
            )

        # 2. Embedded HTML forms attempting inline credential harvesting
        forms = soup.find_all("form")
        if forms:
            action = str(forms[0].get("action", "(inline)"))[:120]
            signals.append(
                DetectedSignal(
                    category="html_deception",
                    severity="critical",
                    indicator_name="embedded_html_form",
                    matched_excerpt=f"form action={action}",
                    weight=30.0,
                    explanation="Email embeds an HTML <form> element, a hallmark of credential-harvesting phishing templates.",
                )
            )

        # 3. Password inputs inside email HTML
        pw_inputs = soup.find_all("input", attrs={"type": re.compile(r"^password$", re.I)})
        if pw_inputs:
            signals.append(
                DetectedSignal(
                    category="credential_harvesting",
                    severity="critical",
                    indicator_name="inline_password_input",
                    matched_excerpt="<input type='password'>",
                    weight=35.0,
                    explanation="HTML email directly embeds a password input field.",
                )
            )

        return signals

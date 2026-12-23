"""Business Email Compromise (BEC) financial diversion and executive pretext profiler."""

from __future__ import annotations

import re

from app.intelligence.models import BecProfileResult


_BEC_BANK_RE = re.compile(
    r"\b(?:iban|swift(?:\s*/\s*bic)?|aba\s+routing|routing\s+number|beneficiary\s+account|new\s+bank\s+details|direct\s+deposit\s+update)\b",
    re.I,
)
_BEC_PAYMENT_RE = re.compile(
    r"\b(?:urgent\s+wire|same-?day\s+ach|process\s+this\s+payment|overdue\s+vendor\s+invoice|remit\s+funds|purchase\s+(?:apple|amazon|google\s+play)\s+gift\s+cards)\b",
    re.I,
)
_BEC_SECRECY_RE = re.compile(
    r"\b(?:keep\s+this\s+confidential|do\s+not\s+call|in\s+a\s+meeting\s+right\s+now|reply\s+by\s+email\s+only|handle\s+discreetly|do\s+not\s+discuss\s+with)\b",
    re.I,
)
_BEC_AUTHORITY_RE = re.compile(
    r"\b(?:are\s+you\s+available\s+(?:at\s+your\s+desk|right\s+now)|need\s+a\s+quick\s+favor|ceo\s+request|cfo\s+approval|board\s+acquisition)\b",
    re.I,
)


def profile_bec_indicators(subject: str, body: str) -> BecProfileResult:
    """Evaluate email text for BEC wire-fraud, vendor redirection, and confidentiality pressure."""
    combined = f"{subject or ''}\n{body or ''}"
    tactics: list[str] = []
    excerpts: list[str] = []
    score = 0.0

    bank_match = _BEC_BANK_RE.search(combined)
    pay_match = _BEC_PAYMENT_RE.search(combined)
    sec_match = _BEC_SECRECY_RE.search(combined)
    auth_match = _BEC_AUTHORITY_RE.search(combined)

    if bank_match:
        score += 35.0
        tactics.append("bank_account_diversion")
        excerpts.append(bank_match.group(0))
    if pay_match:
        score += 35.0
        tactics.append("urgent_payment_or_giftcard")
        excerpts.append(pay_match.group(0))
    if sec_match:
        score += 25.0
        tactics.append("out_of_band_secrecy_pressure")
        excerpts.append(sec_match.group(0))
    if auth_match:
        score += 18.0
        tactics.append("executive_pretext")
        excerpts.append(auth_match.group(0))

    # Compounding boost when payment/banking alteration combines with secrecy pressure.
    if (bank_match or pay_match) and sec_match:
        score += 15.0

    return BecProfileResult(
        bec_score=round(min(100.0, score), 1),
        detected_tactics=tactics,
        contains_bank_identifier=bool(bank_match),
        contains_secrecy_pressure=bool(sec_match),
        excerpts=excerpts,
    )

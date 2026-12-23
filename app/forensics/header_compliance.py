"""Static RFC 5322 mandatory header and spoofing anomaly compliance auditor."""

from __future__ import annotations

import email
import re
from email import policy
from email.utils import parseaddr, parsedate_to_datetime

from pydantic import BaseModel, Field


_MSG_ID_DOMAIN_RE = re.compile(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


class HeaderComplianceReport(BaseModel):
    """RFC 5322 syntactic hygiene and cross-header anomaly findings."""

    is_compliant: bool
    from_count: int
    has_message_id: bool
    has_valid_date: bool
    message_id_domain: str = ""
    from_domain: str = ""
    message_id_matches_from: bool = False
    anomalies: list[str] = Field(default_factory=list)


def audit_rfc5322_headers(raw_eml_bytes: bytes) -> HeaderComplianceReport:
    """Audit raw RFC 5322 headers for duplicate From headers, Message-ID mismatch, or missing Date."""
    msg = email.message_from_bytes(raw_eml_bytes, policy=policy.default)
    from_headers = msg.get_all("From", [])
    subject = str(msg.get("Subject") or "").strip()
    date_raw = str(msg.get("Date") or "").strip()
    msg_id = str(msg.get("Message-ID") or "").strip()
    anomalies: list[str] = []

    if not from_headers:
        anomalies.append("Missing mandatory RFC 5322 'From' header.")
    elif len(from_headers) > 1:
        anomalies.append(f"Multiple 'From' headers detected ({len(from_headers)}); possible display-parser bypass.")

    _, from_addr = parseaddr(from_headers[0]) if from_headers else ("", "")
    from_domain = from_addr.rsplit("@", 1)[-1].strip().lower() if "@" in from_addr else ""

    has_valid_date = False
    if not date_raw:
        anomalies.append("Missing mandatory RFC 5322 'Date' header.")
    else:
        try:
            parsedate_to_datetime(date_raw)
            has_valid_date = True
        except (TypeError, ValueError):
            anomalies.append(f"Unparseable or malformed 'Date' header: {date_raw[:60]}")

    has_msg_id = bool(msg_id)
    msg_id_domain = ""
    if not has_msg_id:
        anomalies.append("Missing 'Message-ID' header commonly omitted by bulk spam mailers.")
    else:
        m = _MSG_ID_DOMAIN_RE.search(msg_id)
        if m:
            msg_id_domain = m.group(1).lower()

    id_matches_from = bool(
        from_domain
        and msg_id_domain
        and (msg_id_domain == from_domain or msg_id_domain.endswith(f".{from_domain}"))
    )
    if has_msg_id and from_domain and msg_id_domain and not id_matches_from:
        anomalies.append(f"Message-ID domain ({msg_id_domain}) differs from From domain ({from_domain}).")

    if not subject:
        anomalies.append("Missing or empty 'Subject' header.")

    return HeaderComplianceReport(
        is_compliant=len(anomalies) == 0,
        from_count=len(from_headers),
        has_message_id=has_msg_id,
        has_valid_date=has_valid_date,
        message_id_domain=msg_id_domain,
        from_domain=from_domain,
        message_id_matches_from=id_matches_from,
        anomalies=anomalies,
    )

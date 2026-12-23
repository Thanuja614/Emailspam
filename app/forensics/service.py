"""Deep static forensics synthesis service over persisted email analysis records."""

from __future__ import annotations

from app.forensics.homoglyph_detector import inspect_domain_homoglyphs
from app.forensics.models import DeepForensicsReport, HomoglyphFinding, SmugglingFinding
from app.forensics.smuggling_detector import detect_rlo_filename, scan_html_smuggling
from app.schemas.analysis import EmailAnalysisDetailOut


def build_deep_forensics_report(detail: EmailAnalysisDetailOut) -> DeepForensicsReport:
    """Run homoglyph, IDN punycode, Unicode RLO, and static smuggling checks on an analysis."""
    seen_hosts: set[str] = set()
    homoglyphs: list[HomoglyphFinding] = []
    smuggling: list[SmugglingFinding] = []
    risk_notes: list[str] = []

    hosts_to_inspect = [detail.sender_domain] + [u.domain for u in detail.urls]
    for raw_host in hosts_to_inspect:
        host = (raw_host or "").strip().lower()
        if not host or host in seen_hosts:
            continue
        seen_hosts.add(host)
        finding = inspect_domain_homoglyphs(host)
        if finding is not None:
            homoglyphs.append(finding)

    for att in detail.attachments:
        rlo = detect_rlo_filename(att.filename)
        if rlo is not None:
            smuggling.append(rlo)

    smuggling.extend(scan_html_smuggling(detail.body_excerpt))

    if detail.auth_dmarc == "fail" or detail.auth_spf == "fail":
        risk_notes.append(
            f"Authentication verification failures detected (SPF={detail.auth_spf}, DKIM={detail.auth_dkim}, DMARC={detail.auth_dmarc})."
        )
    if detail.received_hops >= 6:
        risk_notes.append(f"Elevated relay chain depth observed ({detail.received_hops} SMTP hops).")
    if detail.reply_to_email and detail.sender_email and detail.reply_to_email.lower() != detail.sender_email.lower():
        risk_notes.append(
            f"Reply-To address ({detail.reply_to_email}) diverges from From sender ({detail.sender_email})."
        )

    total_flags = len(homoglyphs) + len(smuggling)
    return DeepForensicsReport(
        analysis_uuid=detail.analysis_uuid,
        homoglyph_findings=homoglyphs,
        smuggling_findings=smuggling,
        overall_forensic_flags=total_flags,
        risk_notes=risk_notes,
    )

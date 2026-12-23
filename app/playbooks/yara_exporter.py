"""Offline YARA rule synthesizer generating mail-gateway hunting rules from analysis artifacts."""

from __future__ import annotations

import re

from app.schemas.analysis import EmailAnalysisDetailOut
from app.services.ioc_extractor import _refang_for_stix


def _yara_escape(value: str) -> str:
    """Escape backslashes, quotes, and newlines inside YARA double-quoted string literals."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", " ")
        .replace("\n", " ")
        .strip()
    )


def generate_yara_rule(detail: EmailAnalysisDetailOut) -> str:
    """Synthesize a portable YARA hunting rule targeting the message's observed artifacts."""
    short_id = re.sub(r"[^A-Za-z0-9_]", "_", detail.analysis_uuid[:12])
    rule_name = f"SentinelMail_EmailThreat_{short_id}"

    strings: list[tuple[str, str]] = []
    seen_values: set[str] = set()

    def _push_string(prefix: str, raw_val: str) -> None:
        cleaned = _yara_escape(raw_val)[:120]
        if cleaned and len(cleaned) >= 4 and cleaned not in seen_values:
            seen_values.add(cleaned)
            strings.append((f"${prefix}_{len(strings) + 1}", cleaned))

    if detail.subject and detail.subject != "(No Subject)":
        _push_string("subj", detail.subject)

    if detail.sender_domain and detail.sender_risk_score >= 20.0:
        _push_string("dom", detail.sender_domain)

    for url_item in detail.urls[:5]:
        if url_item.domain:
            _push_string("url_dom", url_item.domain)
        refanged = _refang_for_stix(url_item.defanged_url)
        if url_item.risk_score >= 30.0:
            _push_string("url", refanged)

    for att in detail.attachments[:5]:
        _push_string("att", att.filename)

    for sig in detail.signals[:4]:
        if sig.matched_excerpt:
            _push_string("sig", sig.matched_excerpt)

    if not strings:
        _push_string("sha256", detail.content_sha256)

    meta_lines = [
        f'        description = "SentinelMail static hunting rule for {_yara_escape(detail.risk_level)}"',
        f'        analysis_uuid = "{_yara_escape(detail.analysis_uuid)}"',
        f'        content_sha256 = "{_yara_escape(detail.content_sha256)}"',
        f'        composite_risk_score = "{detail.composite_risk_score:.1f}"',
        f'        generated_utc = "{detail.created_at.strftime("%Y-%m-%dT%H:%M:%SZ")}"',
    ]

    string_lines = [f'        {var} = "{val}" nocase ascii wide' for var, val in strings]
    condition = "2 of them" if len(strings) >= 3 else "any of them"

    return (
        f"rule {rule_name} {{\n"
        f"    meta:\n" + "\n".join(meta_lines) + "\n"
        f"    strings:\n" + "\n".join(string_lines) + "\n"
        f"    condition:\n"
        f"        {condition}\n"
        f"}}\n"
    )

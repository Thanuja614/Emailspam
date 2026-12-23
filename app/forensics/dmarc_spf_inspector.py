"""Static RFC 7489 DMARC and RFC 7208 SPF TXT policy syntax evaluators (zero DNS calls)."""

from __future__ import annotations

import re

from app.forensics.models import DmarcRecordInfo, SpfRecordInfo


_TAG_RE = re.compile(r"([A-Za-z0-9]+)\s*=\s*([^;]+)")


def parse_dmarc_policy_record(txt_record: str) -> DmarcRecordInfo:
    """Evaluate a DMARC TXT record string and report enforcement gaps."""
    cleaned = (txt_record or "").strip()
    if not cleaned:
        return DmarcRecordInfo(weaknesses=["Empty DMARC policy record."])

    tags = {m.group(1).strip().lower(): m.group(2).strip().lower() for m in _TAG_RE.finditer(cleaned)}
    version = tags.get("v", "")
    policy = tags.get("p", "")
    sub_policy = tags.get("sp", policy)
    adkim = tags.get("adkim", "r")
    aspf = tags.get("aspf", "r")
    has_rua = bool(tags.get("rua", ""))

    pct = 100
    raw_pct = tags.get("pct", "100")
    if raw_pct.isdigit():
        pct = max(0, min(100, int(raw_pct)))

    weaknesses: list[str] = []
    if version != "dmarc1":
        weaknesses.append("Missing or invalid DMARC v=DMARC1 tag.")
    if policy == "none" or not policy:
        weaknesses.append("Permissive p=none DMARC policy does not quarantine or reject spoofed mail.")
    if pct < 100:
        weaknesses.append(f"Partial DMARC enforcement coverage (pct={pct}%) leaves traffic unpoliced.")
    if not has_rua:
        weaknesses.append("No aggregate telemetry destination (rua=) configured.")

    return DmarcRecordInfo(
        version=version,
        policy=policy,
        subdomain_policy=sub_policy,
        percentage=pct,
        dkim_alignment=adkim,
        spf_alignment=aspf,
        has_aggregate_reporting=has_rua,
        weaknesses=weaknesses,
    )


def parse_spf_policy_record(txt_record: str) -> SpfRecordInfo:
    """Evaluate an SPF TXT record string for permissive +all wildcards and DNS lookup excess."""
    tokens = (txt_record or "").strip().split()
    if not tokens:
        return SpfRecordInfo(warnings=["Empty SPF policy record."])

    version = tokens[0].lower()
    mechanisms = tokens[1:]
    includes_count = sum(1 for tok in mechanisms if tok.lower().startswith("include:"))

    all_qualifier = "missing"
    for tok in reversed(mechanisms):
        low = tok.lower()
        if low.endswith("all"):
            all_qualifier = low[0] if low[0] in {"-", "~", "?", "+"} else "+"
            break

    is_permissive = all_qualifier == "+"
    warnings: list[str] = []
    if version != "v=spf1":
        warnings.append("SPF record does not start with v=spf1.")
    if is_permissive:
        warnings.append("Critical: '+all' wildcard authorizes any IP on the Internet to send mail.")
    elif all_qualifier == "?":
        warnings.append("Neutral '?all' qualifier provides no enforcement signal.")
    elif all_qualifier == "missing":
        warnings.append("Missing terminal 'all' mechanism in SPF record.")

    if includes_count > 10:
        warnings.append(f"SPF record exceeds RFC 7208 10-lookup limit ({includes_count} include terms).")

    return SpfRecordInfo(
        version=version,
        mechanisms=mechanisms,
        all_qualifier=all_qualifier,
        includes_count=includes_count,
        is_permissive_wildcard=is_permissive,
        warnings=warnings,
    )

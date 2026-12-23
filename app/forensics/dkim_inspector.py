"""Static RFC 6376 DKIM-Signature tag parser and From-domain alignment evaluator."""

from __future__ import annotations

import re

import tldextract

from app.forensics.models import DkimSignatureInfo


_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
_TAG_PAIR_RE = re.compile(r"([A-Za-z][A-Za-z0-9_]*)\s*=\s*([^;]*)")


def _org_domain(domain: str) -> str:
    cleaned = domain.strip().lower().lstrip("@")
    if not cleaned:
        return ""
    ext = _TLD_EXTRACTOR(cleaned)
    return (ext.top_domain_under_public_suffix or cleaned).lower()


def parse_dkim_signature_header(header_value: str, *, from_domain: str = "") -> DkimSignatureInfo:
    """Parse tag=value pairs from a folded RFC 6376 DKIM-Signature header without DNS lookups."""
    unfolded = re.sub(r"[\r\n]+\s*", "", header_value or "").strip()
    if not unfolded:
        return DkimSignatureInfo(warnings=["Empty DKIM-Signature header."])

    tags: dict[str, str] = {}
    for match in _TAG_PAIR_RE.finditer(unfolded):
        key = match.group(1).strip().lower()
        val = re.sub(r"\s+", "", match.group(2))
        tags[key] = val

    version = tags.get("v", "")
    algorithm = tags.get("a", "").lower()
    signing_domain = tags.get("d", "").lower()
    selector = tags.get("s", "")
    canonicalization = tags.get("c", "simple/simple").lower()
    signed_headers = [h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()]
    body_hash_present = bool(tags.get("bh", "")) and bool(tags.get("b", ""))

    weak_algorithm = algorithm in {"rsa-sha1", "sha1"} or algorithm.endswith("-sha1")
    warnings: list[str] = []

    if version != "1":
        warnings.append(f"Unexpected or missing DKIM version tag (v={version or 'missing'}).")
    if not signing_domain or not selector:
        warnings.append("Missing required DKIM signing domain (d=) or selector (s=) tag.")
    if not body_hash_present:
        warnings.append("Missing DKIM body hash (bh=) or cryptographic signature (b=).")
    if weak_algorithm:
        warnings.append(f"Deprecated weak DKIM signing algorithm detected ({algorithm}); SHA-256 is required.")
    if "from" not in signed_headers:
        warnings.append("Critical security gap: 'From' header is not covered in DKIM h= signed-headers list.")

    aligned = False
    if signing_domain and from_domain:
        aligned = _org_domain(signing_domain) == _org_domain(from_domain)
        if not aligned:
            warnings.append(
                f"DKIM organizational domain ({signing_domain}) does not align with From domain ({from_domain})."
            )

    return DkimSignatureInfo(
        version=version,
        algorithm=algorithm,
        signing_domain=signing_domain,
        selector=selector,
        canonicalization=canonicalization,
        signed_headers=signed_headers,
        body_hash_present=body_hash_present,
        weak_algorithm=weak_algorithm,
        aligned_with_from=aligned,
        warnings=warnings,
    )

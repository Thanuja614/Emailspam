"""Pydantic DTOs for URL de-obfuscation, BEC pretext profiling, and typosquat analysis."""

from __future__ import annotations

from pydantic import BaseModel, Field


class RedirectChainResult(BaseModel):
    """Unpacked open-redirect and Base64 URL parameter chain (defanged for analyst safety)."""

    defanged_initial_url: str
    defanged_final_url: str
    redirect_hops: int = 0
    used_base64_parameter: bool = False
    defanged_chain: list[str] = Field(default_factory=list)


class ObfuscatedUriResult(BaseModel):
    """De-obfuscation findings for octal/DWORD IPv4 hosts and active scriptable URIs."""

    raw_defanged: str
    is_scriptable_scheme: bool = False
    is_obfuscated_ip: bool = False
    resolved_dotted_ipv4: str | None = None
    reasons: list[str] = Field(default_factory=list)


class BecProfileResult(BaseModel):
    """Business Email Compromise (BEC) payment diversion and authority pretext scores."""

    bec_score: float = Field(default=0.0, ge=0.0, le=100.0)
    detected_tactics: list[str] = Field(default_factory=list)
    contains_bank_identifier: bool = False
    contains_secrecy_pressure: bool = False
    excerpts: list[str] = Field(default_factory=list)


class TyposquatMatchResult(BaseModel):
    """Closest protected brand domain match ranked by Damerau-Levenshtein edit distance."""

    candidate_domain: str
    matched_brand_domain: str
    edit_distance: int
    normalized_similarity: float
    is_typosquat_suspect: bool = False

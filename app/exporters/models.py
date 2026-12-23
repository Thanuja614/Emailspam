"""Shared exporter metadata models for Sigma, SARIF, and ChatOps outputs."""

from __future__ import annotations

from pydantic import BaseModel


class ExporterSummaryOut(BaseModel):
    """Metadata summary describing a generated detection rule or alert bundle."""

    format_name: str
    analysis_uuid: str
    rule_id: str
    item_count: int

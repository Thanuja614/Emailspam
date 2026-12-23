"""CLI tool exporting Sigma YAML, YARA, and SARIF 2.1.0 bundles from static .eml fixtures."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_settings  # noqa: E402
from app.exporters import generate_sarif_report, generate_sigma_yaml  # noqa: E402
from app.ml.predictor import SpamPredictor  # noqa: E402
from app.playbooks import generate_yara_rule  # noqa: E402
from app.schemas.analysis import (  # noqa: E402
    AttachmentIndicatorOut,
    EmailAnalysisDetailOut,
    ThreatSignalOut,
    UrlIndicatorOut,
)
from app.security.upload_guard import validate_eml_upload  # noqa: E402
from app.services.email_parser import EmailParserService  # noqa: E402
from app.services.phishing_detector import PhishingDetectorService  # noqa: E402
from app.services.risk_scorer import RISK_SAFE, RiskScoringEngine  # noqa: E402
from app.services.text_preprocessor import TextPreprocessor  # noqa: E402
from app.services.url_analyzer import UrlAnalyzerService  # noqa: E402
from scripts.scan_eml import collect_eml_targets  # noqa: E402


def export_rules_for_directory(target: Path, output_dir: Path, *, model_dir: Path | None = None) -> list[dict[str, str]]:
    """Analyze target .eml files statically and write Sigma, YARA, and SARIF artifacts cleanly."""
    settings = get_settings()
    targets = collect_eml_targets(target)
    if not targets:
        raise FileNotFoundError(f"No .eml files found under {target}")

    prep = TextPreprocessor(nltk_data_dir=settings.nltk_data_path)
    predictor = SpamPredictor(model_dir=model_dir or settings.model_dir_path)
    predictor.load_or_reload()
    parser = EmailParserService(max_mime_parts=settings.MAX_MIME_PARTS)
    url_analyzer = UrlAnalyzerService(max_urls=settings.MAX_ANALYSIS_URLS)
    phishing_detector = PhishingDetectorService(preprocessor=prep)
    risk_scorer = RiskScoringEngine()

    output_dir.mkdir(parents=True, exist_ok=True)
    generated: list[dict[str, str]] = []

    for eml_path in targets:
        raw_bytes = eml_path.read_bytes()
        safe_name = validate_eml_upload(eml_path.name, raw_bytes, max_bytes=settings.MAX_EML_UPLOAD_BYTES)
        parsed = parser.parse_eml_bytes(raw_bytes, safe_name)
        urls = url_analyzer.analyze_email_urls(parsed.plain_body, parsed.html_body)
        phishing = phishing_detector.evaluate(parsed)
        ml_res = predictor.predict(parsed.subject, parsed.combined_body_text)
        risk = risk_scorer.score(parsed=parsed, ml_result=ml_res, phishing=phishing, url_result=urls)

        if risk.risk_level == RISK_SAFE:
            continue

        analysis_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, parsed.content_sha256))
        detail = EmailAnalysisDetailOut(
            analysis_uuid=analysis_uuid,
            source_type=parsed.source_type,
            source_filename=parsed.source_filename,
            sender_email=parsed.sender_email,
            sender_domain=parsed.sender_domain,
            subject=parsed.subject,
            ml_prediction=ml_res.prediction_label,
            ml_spam_probability=ml_res.spam_probability,
            ml_confidence=ml_res.model_confidence,
            phishing_score=phishing.phishing_score,
            composite_risk_score=risk.composite_risk_score,
            risk_level=risk.risk_level,
            security_certainty=risk.security_certainty,
            processing_ms=1.0,
            created_at=datetime.now(timezone.utc),
            content_sha256=parsed.content_sha256,
            sender_name=parsed.sender_name,
            reply_to_email=parsed.reply_to_email,
            return_path_email=parsed.return_path_email,
            auth_spf=parsed.auth_spf,
            auth_dkim=parsed.auth_dkim,
            auth_dmarc=parsed.auth_dmarc,
            received_hops=parsed.received_hops,
            body_excerpt=parsed.body_excerpt,
            ml_model_name=ml_res.model_name,
            url_risk_score=urls.aggregate_url_risk,
            sender_risk_score=phishing.sender_risk_score,
            attachment_risk_score=max((a.risk_score for a in parsed.attachments), default=0.0),
            certainty_note=risk.certainty_note,
            executive_summary=risk.executive_summary,
            recommendations=risk.recommendations,
            urls=[
                UrlIndicatorOut(
                    defanged_url=u.defanged_url,
                    domain=u.domain,
                    registered_domain=u.registered_domain,
                    scheme=u.scheme,
                    is_ip_literal=u.is_ip_literal,
                    is_shortener=u.is_shortener,
                    is_punycode=u.is_punycode,
                    has_anchor_mismatch=u.has_anchor_mismatch,
                    spoof_target_brand=u.spoof_target_brand,
                    risk_score=u.risk_score,
                    reasons=u.reasons,
                )
                for u in urls.urls
            ],
            attachments=[
                AttachmentIndicatorOut(
                    filename=a.filename,
                    content_type=a.content_type,
                    size_bytes=a.size_bytes,
                    sha256_digest=a.sha256_digest,
                    shannon_entropy=a.shannon_entropy,
                    has_double_extension=a.has_double_extension,
                    is_executable_risk=a.is_executable_risk,
                    risk_score=a.risk_score,
                    risk_reason=a.risk_reason,
                )
                for a in parsed.attachments
            ],
            signals=[
                ThreatSignalOut(
                    category=s.category,
                    severity=s.severity,
                    indicator_name=s.indicator_name,
                    matched_excerpt=s.matched_excerpt,
                    weight=s.weight,
                    explanation=s.explanation,
                )
                for s in phishing.signals
            ],
        )

        stem = Path(safe_name).stem
        sigma_file = output_dir / f"{stem}.sigma.yml"
        yara_file = output_dir / f"{stem}.yar"
        sarif_file = output_dir / f"{stem}.sarif.json"
        sigma_file.write_text(generate_sigma_yaml(detail), encoding="utf-8")
        yara_file.write_text(generate_yara_rule(detail), encoding="utf-8")
        sarif_file.write_text(json.dumps(generate_sarif_report(detail), indent=2), encoding="utf-8")
        generated.append(
            {
                "source_eml": safe_name,
                "sigma": str(sigma_file),
                "yara": str(yara_file),
                "sarif": str(sarif_file),
            }
        )

    return generated


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export Sigma, YARA, and SARIF rules from .eml threat samples.")
    parser.add_argument("--target", default=str(PROJECT_ROOT / "data" / "samples"))
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    bundles = export_rules_for_directory(Path(args.target), Path(args.output_dir))
    if args.json:
        print(json.dumps(bundles, indent=2))
    else:
        print(f"Exported {len(bundles)} rule bundle(s) into {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

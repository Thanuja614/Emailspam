"""Headless SOC CLI utility for static scanning of .eml files or directories."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_settings  # noqa: E402
from app.ml.predictor import SpamPredictor  # noqa: E402
from app.security.upload_guard import validate_eml_upload  # noqa: E402
from app.services.email_parser import EmailParserService  # noqa: E402
from app.services.phishing_detector import PhishingDetectorService  # noqa: E402
from app.services.risk_scorer import RISK_HIGH, RiskScoringEngine  # noqa: E402
from app.services.text_preprocessor import TextPreprocessor  # noqa: E402
from app.services.url_analyzer import UrlAnalyzerService  # noqa: E402


def scan_eml_path(
    eml_path: Path,
    *,
    predictor: SpamPredictor,
    parser: EmailParserService,
    url_analyzer: UrlAnalyzerService,
    phishing_detector: PhishingDetectorService,
    risk_scorer: RiskScoringEngine,
    max_bytes: int,
) -> dict[str, object]:
    """Run full static analysis on a single .eml file without persisting DB records."""
    raw_bytes = eml_path.read_bytes()
    safe_name = validate_eml_upload(eml_path.name, raw_bytes, max_bytes=max_bytes)
    parsed = parser.parse_eml_bytes(raw_bytes, safe_name)
    urls = url_analyzer.analyze_email_urls(parsed.plain_body, parsed.html_body)
    phishing = phishing_detector.evaluate(parsed)
    ml_res = predictor.predict(parsed.subject, parsed.combined_body_text)
    risk = risk_scorer.score(parsed=parsed, ml_result=ml_res, phishing=phishing, url_result=urls)

    return {
        "file": str(eml_path),
        "subject": parsed.subject,
        "sender": parsed.sender_email,
        "ml_prediction": ml_res.prediction_label,
        "ml_spam_probability": ml_res.spam_probability,
        "ml_confidence": ml_res.model_confidence,
        "phishing_score": phishing.phishing_score,
        "url_risk_score": urls.aggregate_url_risk,
        "composite_risk_score": risk.composite_risk_score,
        "risk_level": risk.risk_level,
        "security_certainty": risk.security_certainty,
        "defanged_urls": [u.defanged_url for u in urls.urls],
        "signals": [s.indicator_name for s in phishing.signals],
        "recommendations": risk.recommendations,
    }


def collect_eml_targets(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(p for p in target.rglob("*.eml") if p.is_file())
    raise FileNotFoundError(f"Target path not found: {target}")


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(
        description="SentinelMail headless static .eml scanner (zero execution or network calls)."
    )
    arg_parser.add_argument("target", help="Path to an .eml file or directory containing .eml files")
    arg_parser.add_argument("--json", action="store_true", help="Output structured JSON report")
    arg_parser.add_argument(
        "--fail-on-high-risk",
        action="store_true",
        help="Exit with code 2 if any scanned file evaluates as High Risk / Potential Phishing",
    )
    args = arg_parser.parse_args(argv)

    settings = get_settings()
    targets = collect_eml_targets(Path(args.target))
    if not targets:
        print("No .eml files found at target location.", file=sys.stderr)
        return 1

    prep = TextPreprocessor(nltk_data_dir=settings.nltk_data_path)
    predictor = SpamPredictor(model_dir=settings.model_dir_path)
    predictor.load_or_reload()
    parser = EmailParserService(max_mime_parts=settings.MAX_MIME_PARTS)
    url_analyzer = UrlAnalyzerService(max_urls=settings.MAX_ANALYSIS_URLS)
    phishing_detector = PhishingDetectorService(preprocessor=prep)
    risk_scorer = RiskScoringEngine()

    results = [
        scan_eml_path(
            path,
            predictor=predictor,
            parser=parser,
            url_analyzer=url_analyzer,
            phishing_detector=phishing_detector,
            risk_scorer=risk_scorer,
            max_bytes=settings.MAX_EML_UPLOAD_BYTES,
        )
        for path in targets
    ]

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(f"{'File':<34} {'Score':>7} {'ML':<12} {'Risk Level'}")
        print("-" * 82)
        for res in results:
            name = Path(str(res["file"])).name[:32]
            print(f"{name:<34} {res['composite_risk_score']:>7.1f} {res['ml_prediction']:<12} {res['risk_level']}")

    if args.fail_on_high_risk and any(r["risk_level"] == RISK_HIGH for r in results):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

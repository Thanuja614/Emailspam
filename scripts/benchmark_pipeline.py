"""Headless throughput and latency benchmark CLI for the static email analysis pipeline."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_settings  # noqa: E402
from app.ml.predictor import SpamPredictor  # noqa: E402
from app.services.email_parser import EmailParserService  # noqa: E402
from app.services.phishing_detector import PhishingDetectorService  # noqa: E402
from app.services.risk_scorer import RiskScoringEngine  # noqa: E402
from app.services.text_preprocessor import TextPreprocessor  # noqa: E402
from app.services.url_analyzer import UrlAnalyzerService  # noqa: E402
from scripts.scan_eml import collect_eml_targets, scan_eml_path  # noqa: E402


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    weight = rank - low
    return sorted_values[low] * (1.0 - weight) + sorted_values[high] * weight


def run_benchmark(
    target: Path,
    *,
    iterations: int = 5,
    model_dir: Path | None = None,
) -> dict[str, object]:
    """Benchmark full static parse -> URL -> phishing -> ML -> risk scoring throughput."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")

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

    latencies_ms: list[float] = []
    bench_start = time.perf_counter()
    for _ in range(iterations):
        for eml_path in targets:
            t0 = time.perf_counter()
            scan_eml_path(
                eml_path,
                predictor=predictor,
                parser=parser,
                url_analyzer=url_analyzer,
                phishing_detector=phishing_detector,
                risk_scorer=risk_scorer,
                max_bytes=settings.MAX_EML_UPLOAD_BYTES,
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    total_seconds = max(time.perf_counter() - bench_start, 1e-6)
    sorted_lat = sorted(latencies_ms)
    count = len(sorted_lat)

    return {
        "target": str(target),
        "iterations": iterations,
        "files_per_iteration": len(targets),
        "emails_benchmarked": count,
        "ml_model_loaded": predictor.is_loaded,
        "active_algorithm": predictor.active_algorithm_name,
        "min_ms": round(sorted_lat[0], 3),
        "mean_ms": round(statistics.fmean(sorted_lat), 3),
        "p50_ms": round(_percentile(sorted_lat, 50.0), 3),
        "p95_ms": round(_percentile(sorted_lat, 95.0), 3),
        "max_ms": round(sorted_lat[-1], 3),
        "total_seconds": round(total_seconds, 4),
        "throughput_emails_per_sec": round(count / total_seconds, 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark SentinelMail static analysis latency and throughput.")
    parser.add_argument(
        "--target",
        default=str(PROJECT_ROOT / "data" / "samples"),
        help="File or directory containing .eml samples",
    )
    parser.add_argument("--iterations", type=int, default=5, help="Number of passes over target .eml files")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON telemetry")
    args = parser.parse_args(argv)

    summary = run_benchmark(Path(args.target), iterations=args.iterations)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"Benchmarked {summary['emails_benchmarked']} email runs in {summary['total_seconds']}s "
            f"({summary['throughput_emails_per_sec']} emails/s) | "
            f"mean={summary['mean_ms']}ms p95={summary['p95_ms']}ms"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

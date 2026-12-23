"""Static security posture and ML artifact integrity self-audit CLI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.config import PLACEHOLDER_PREFIXES, Settings, get_settings  # noqa: E402
from app.ml.registry import compute_file_sha256, load_manifest  # noqa: E402


def _audit_model_manifest(model_dir: Path) -> list[dict[str, object]]:
    """Verify every registered serialized ML artifact matches its recorded SHA-256 digest."""
    manifest = load_manifest(model_dir)
    if manifest is None:
        return [
            {
                "check": "ml_manifest_integrity",
                "status": "fail",
                "details": f"Missing model_manifest.json inside {model_dir}",
            }
        ]

    resolved_root = model_dir.resolve()
    mismatches: list[str] = []
    verified_count = 0

    for entry in manifest.models:
        artifact = (model_dir / entry.artifact_filename).resolve()
        if resolved_root not in artifact.parents:
            mismatches.append(f"{entry.algorithm_name}: path traversal blocked")
            continue
        if not artifact.exists():
            mismatches.append(f"{entry.algorithm_name}: missing artifact {entry.artifact_filename}")
            continue
        actual_sha = compute_file_sha256(artifact)
        if actual_sha != entry.artifact_sha256:
            mismatches.append(f"{entry.algorithm_name}: SHA-256 mismatch")
            continue
        verified_count += 1

    if mismatches:
        return [
            {
                "check": "ml_manifest_integrity",
                "status": "fail",
                "details": "; ".join(mismatches),
            }
        ]
    return [
        {
            "check": "ml_manifest_integrity",
            "status": "pass",
            "details": f"Verified SHA-256 digests for {verified_count} ML model artifact(s).",
        }
    ]


def run_security_audit(
    *,
    settings: Settings | None = None,
    model_dir: Path | None = None,
) -> dict[str, object]:
    """Run offline deployment posture, guardrail, and artifact integrity checks."""
    cfg = settings or get_settings()
    target_model_dir = model_dir or cfg.model_dir_path

    checks: list[dict[str, object]] = []
    checks.extend(_audit_model_manifest(target_model_dir))

    is_prod_like = cfg.APP_ENV in {"production", "staging"}
    weak_secret = cfg.SECRET_KEY.startswith(PLACEHOLDER_PREFIXES) or len(cfg.SECRET_KEY) < 32
    weak_csrf = cfg.CSRF_SECRET_KEY.startswith(PLACEHOLDER_PREFIXES) or len(cfg.CSRF_SECRET_KEY) < 32
    if weak_secret or weak_csrf:
        checks.append(
            {
                "check": "cryptographic_keys",
                "status": "fail" if is_prod_like else "warn",
                "details": "Default or short development secrets configured; replace before production.",
            }
        )
    else:
        checks.append(
            {
                "check": "cryptographic_keys",
                "status": "pass",
                "details": "Session and CSRF signing secrets meet minimum entropy length bounds.",
            }
        )

    upload_ok = cfg.MAX_EML_UPLOAD_BYTES <= 25 * 1024 * 1024 and cfg.MAX_MIME_PARTS <= 512
    checks.append(
        {
            "check": "upload_and_mime_guardrails",
            "status": "pass" if upload_ok else "fail",
            "details": (
                f"MAX_EML_UPLOAD_BYTES={cfg.MAX_EML_UPLOAD_BYTES}, "
                f"MAX_MIME_PARTS={cfg.MAX_MIME_PARTS}, MAX_ANALYSIS_URLS={cfg.MAX_ANALYSIS_URLS}"
            ),
        }
    )

    rate_ok = cfg.AUTH_RATE_LIMIT_MAX_REQUESTS > 0 and cfg.ANALYSIS_RATE_LIMIT_MAX_REQUESTS > 0
    checks.append(
        {
            "check": "rate_limit_configuration",
            "status": "pass" if rate_ok else "fail",
            "details": (
                f"auth={cfg.AUTH_RATE_LIMIT_MAX_REQUESTS}/{cfg.AUTH_RATE_LIMIT_WINDOW_SECONDS}s, "
                f"analysis={cfg.ANALYSIS_RATE_LIMIT_MAX_REQUESTS}/{cfg.ANALYSIS_RATE_LIMIT_WINDOW_SECONDS}s"
            ),
        }
    )

    failed = sum(1 for item in checks if item["status"] == "fail")
    warned = sum(1 for item in checks if item["status"] == "warn")
    return {
        "environment": cfg.APP_ENV,
        "overall_status": "fail" if failed else ("warn" if warned else "pass"),
        "passed_count": sum(1 for item in checks if item["status"] == "pass"),
        "warn_count": warned,
        "fail_count": failed,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SentinelMail security configuration and ML integrity self-audit.")
    parser.add_argument("--json", action="store_true", help="Print structured JSON audit report")
    args = parser.parse_args(argv)

    report = run_security_audit()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report["checks"]:
            print(f"[{str(item['status']).upper():<4}] {item['check']}: {item['details']}")
        print(f"Overall status: {str(report['overall_status']).upper()}")

    return 2 if int(report["fail_count"]) > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())

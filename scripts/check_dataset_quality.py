"""Offline dataset quality, deduplication, and class-balance auditor for training CSVs."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path


def _normalize_binary_label(raw_label: object) -> int | None:
    text = str(raw_label or "").strip().lower()
    if text in {"1", "spam", "phishing", "malicious", "true"}:
        return 1
    if text in {"0", "ham", "legitimate", "benign", "safe", "false"}:
        return 0
    return None


def audit_csv_dataset(
    csv_path: Path,
    *,
    text_column: str = "text",
    label_column: str = "label",
) -> dict[str, object]:
    """Audit CSV corpus completeness, duplicates, label balance, and message length stats."""
    if not csv_path.exists() or not csv_path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {csv_path}")

    total_rows = 0
    missing_text = 0
    invalid_labels = 0
    seen_hashes: set[str] = set()
    duplicates = 0
    label_counts: Counter[int] = Counter()
    lengths: list[int] = []

    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None or text_column not in reader.fieldnames or label_column not in reader.fieldnames:
            raise ValueError(
                f"CSV must contain columns '{text_column}' and '{label_column}' (found {reader.fieldnames})."
            )

        for row in reader:
            total_rows += 1
            raw_text = str(row.get(text_column) or "").strip()
            norm_label = _normalize_binary_label(row.get(label_column))
            if len(raw_text) < 10:
                missing_text += 1
                continue
            if norm_label is None:
                invalid_labels += 1
                continue

            digest = hashlib.sha256(raw_text.lower().encode("utf-8")).hexdigest()
            if digest in seen_hashes:
                duplicates += 1
            else:
                seen_hashes.add(digest)
                label_counts[norm_label] += 1
                lengths.append(len(raw_text))

    unique_clean = len(seen_hashes)
    spam_count = label_counts[1]
    ham_count = label_counts[0]
    spam_ratio = round((spam_count / unique_clean) * 100.0, 2) if unique_clean else 0.0

    return {
        "file": str(csv_path),
        "total_rows": total_rows,
        "missing_or_short_text_rows": missing_text,
        "invalid_label_rows": invalid_labels,
        "duplicate_rows_detected": duplicates,
        "unique_valid_rows": unique_clean,
        "legitimate_count": ham_count,
        "spam_count": spam_count,
        "spam_percentage": spam_ratio,
        "avg_char_length": round(sum(lengths) / len(lengths), 1) if lengths else 0.0,
        "max_char_length": max(lengths) if lengths else 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit training CSV corpus quality and class balance.")
    parser.add_argument("--path", required=True, help="Path to CSV training dataset")
    parser.add_argument("--text-column", default="text")
    parser.add_argument("--label-column", default="label")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    report = audit_csv_dataset(
        Path(args.path),
        text_column=args.text_column,
        label_column=args.label_column,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Audited {report['total_rows']} rows -> {report['unique_valid_rows']} unique valid "
            f"({report['duplicate_rows_detected']} duplicates, {report['spam_percentage']}% spam)"
        )
    return 0 if report["unique_valid_rows"] > 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())

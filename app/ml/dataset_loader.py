"""Dataset ingestion, cleaning, missing-value handling, deduplication, and leakage-free splitting."""

from __future__ import annotations

import email
import hashlib
import logging
from dataclasses import dataclass
from email import policy
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

from app.services.text_preprocessor import TextPreprocessor


logger = logging.getLogger("espd.ml.data")


@dataclass(frozen=True)
class PreparedDataset:
    """Clean, deduplicated, strictly disjoint training and holdout test splits."""

    X_train: list[str]
    X_test: list[str]
    y_train: list[int]
    y_test: list[int]
    total_raw_rows: int
    total_clean_rows: int
    duplicates_removed: int
    dataset_sources: list[str]


def _extract_email_file_text(file_path: Path) -> str:
    """Parse a raw RFC 5322 corpus email file into combined subject + readable body text."""
    try:
        raw_bytes = file_path.read_bytes()
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)
        subject = str(msg.get("Subject") or "").strip()
        parts: list[str] = []
        if msg.is_multipart():
            for part in msg.walk():
                if part.is_multipart():
                    continue
                ctype = (part.get_content_type() or "").lower()
                if ctype in {"text/plain", "text/html"}:
                    try:
                        content = part.get_content()
                        if isinstance(content, str):
                            parts.append(content)
                    except Exception:
                        payload = part.get_payload(decode=True)
                        if isinstance(payload, bytes):
                            parts.append(payload.decode("utf-8", errors="replace"))
        else:
            try:
                content = msg.get_content()
                if isinstance(content, str):
                    parts.append(content)
            except Exception:
                payload = msg.get_payload(decode=True)
                if isinstance(payload, bytes):
                    parts.append(payload.decode("utf-8", errors="replace"))

        body = TextPreprocessor.strip_html_to_text("\n".join(parts), max_chars=25_000)
        return f"{subject} {body}".strip()
    except Exception:
        return ""


def _load_spamassassin_dir(raw_dir: Path) -> list[dict[str, object]]:
    """Load extracted Apache SpamAssassin easy_ham/hard_ham/spam directories."""
    records: list[dict[str, object]] = []
    sa_root = raw_dir / "spamassassin"
    if not sa_root.exists():
        return records

    for folder in sa_root.iterdir():
        if not folder.is_dir():
            continue
        name_lower = folder.name.lower()
        if "spam" in name_lower:
            label = 1
        elif "ham" in name_lower:
            label = 0
        else:
            continue

        for msg_file in folder.iterdir():
            if not msg_file.is_file() or msg_file.name == "cmds":
                continue
            text = _extract_email_file_text(msg_file)
            if len(text) >= 15:
                records.append({"text": text, "label": label, "source": "apache_spamassassin"})
    return records


def _load_uci_sms(raw_dir: Path) -> list[dict[str, object]]:
    """Load UCI SMS Spam Collection (CC BY 4.0) supplemental short-text corpus."""
    sms_file = raw_dir / "uci_sms" / "SMSSpamCollection"
    if not sms_file.exists():
        return []
    records: list[dict[str, object]] = []
    df = pd.read_csv(sms_file, sep="\t", names=["label_raw", "text"], quoting=3, on_bad_lines="skip")
    for row in df.itertuples(index=False):
        label_str = str(getattr(row, "label_raw", "")).strip().lower()
        text_val = getattr(row, "text", None)
        if pd.isna(text_val):
            continue
        if label_str == "spam":
            records.append({"text": str(text_val), "label": 1, "source": "uci_sms_spam_cc_by_4"})
        elif label_str == "ham":
            records.append({"text": str(text_val), "label": 0, "source": "uci_sms_spam_cc_by_4"})
    return records


def _load_phishing_csv(raw_dir: Path, max_rows: int = 20_000) -> list[dict[str, object]]:
    """Load CC BY-SA 4.0 phishing/spam email CSV if present locally."""
    csv_path = raw_dir / "phishing_email" / "Phishing_Email.csv"
    if not csv_path.exists():
        return []
    df = pd.read_csv(csv_path)
    text_col = next((c for c in df.columns if "text" in c.lower()), None)
    type_col = next((c for c in df.columns if "type" in c.lower() or "label" in c.lower()), None)
    if not text_col or not type_col:
        return []

    df = df[[text_col, type_col]].dropna()
    if len(df) > max_rows:
        df = df.sample(n=max_rows, random_state=42)

    records: list[dict[str, object]] = []
    # Iterate column arrays directly because CSV headers with spaces (e.g., "Email Text")
    # are sanitized by pandas itertuples into positional attributes.
    for raw_text_val, raw_label_val in zip(df[text_col].tolist(), df[type_col].tolist()):
        raw_text = str(raw_text_val)
        raw_label = str(raw_label_val).strip().lower()
        if "phish" in raw_label or "spam" in raw_label or raw_label == "1":
            label = 1
        elif "safe" in raw_label or "ham" in raw_label or "legit" in raw_label or raw_label == "0":
            label = 0
        else:
            continue
        records.append({"text": raw_text[:25_000], "label": label, "source": "open_phishing_email_cc_by_sa_4"})
    return records


def clean_and_deduplicate_dataframe(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Handle missing values, normalize whitespace, filter noise, and deduplicate by SHA-256."""
    if df.empty:
        return df, 0

    cleaned = df.copy()
    cleaned = cleaned.dropna(subset=["text", "label"])
    cleaned["text"] = cleaned["text"].astype(str).str.replace(r"\s+", " ", regex=True).str.strip()
    cleaned = cleaned[cleaned["text"].str.len() >= 10]
    cleaned["label"] = pd.to_numeric(cleaned["label"], errors="coerce")
    cleaned = cleaned.dropna(subset=["label"])
    cleaned["label"] = cleaned["label"].astype(int)
    cleaned = cleaned[cleaned["label"].isin([0, 1])]

    # Canonical SHA-256 deduplication BEFORE train/test splitting prevents identical messages
    # from appearing in both training and evaluation splits (data leakage).
    cleaned["content_hash"] = cleaned["text"].map(
        lambda val: hashlib.sha256(val.lower().encode("utf-8", errors="ignore")).hexdigest()
    )
    before_dedup = len(cleaned)
    cleaned = cleaned.drop_duplicates(subset=["content_hash"], keep="first").reset_index(drop=True)
    duplicates_removed = before_dedup - len(cleaned)
    return cleaned, duplicates_removed


def split_leakage_free(
    df: pd.DataFrame,
    *,
    raw_row_count: int | None = None,
    duplicates_removed: int = 0,
    test_size: float = 0.2,
    random_state: int = 42,
) -> PreparedDataset:
    """Create stratified train/test split and assert zero cross-split content-hash overlap."""
    cleaned, extra_dups = clean_and_deduplicate_dataframe(df)
    total_dups = duplicates_removed + extra_dups
    if len(cleaned) < 20 or cleaned["label"].nunique() < 2:
        raise ValueError(
            "Dataset must contain at least 20 cleaned rows across both legitimate (0) and spam (1) classes."
        )

    X_vals = cleaned["text"].tolist()
    y_vals = cleaned["label"].tolist()
    hashes = cleaned["content_hash"].tolist()

    X_train, X_test, y_train, y_test, h_train, h_test = train_test_split(
        X_vals,
        y_vals,
        hashes,
        test_size=test_size,
        stratify=y_vals,
        random_state=random_state,
    )

    overlap = set(h_train) & set(h_test)
    if overlap:
        raise RuntimeError(f"Data leakage detected: {len(overlap)} overlapping hashes between train and test splits.")

    sources = sorted(cleaned["source"].astype(str).unique().tolist()) if "source" in cleaned.columns else ["custom"]
    return PreparedDataset(
        X_train=X_train,
        X_test=X_test,
        y_train=y_train,
        y_test=y_test,
        total_raw_rows=raw_row_count if raw_row_count is not None else len(df),
        total_clean_rows=len(cleaned),
        duplicates_removed=total_dups,
        dataset_sources=sources,
    )


def load_local_training_dataset(data_dir: Path) -> PreparedDataset:
    """Load all available downloaded open-licensed datasets under data_dir/raw."""
    raw_dir = data_dir / "raw"
    records: list[dict[str, object]] = []
    records.extend(_load_spamassassin_dir(raw_dir))
    records.extend(_load_phishing_csv(raw_dir))
    records.extend(_load_uci_sms(raw_dir))

    if not records:
        raise FileNotFoundError(
            f"No training datasets found under {raw_dir}. Run 'python scripts/download_datasets.py' first."
        )

    raw_df = pd.DataFrame(records)
    logger.info("Loaded %d raw records across open-licensed corpora.", len(raw_df))
    prepared = split_leakage_free(raw_df, raw_row_count=len(raw_df))
    logger.info(
        "Cleaned dataset: %d unique messages (%d duplicates removed), train=%d, test=%d",
        prepared.total_clean_rows,
        prepared.duplicates_removed,
        len(prepared.X_train),
        len(prepared.X_test),
    )
    return prepared

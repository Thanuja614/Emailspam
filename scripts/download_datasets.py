"""Download and extract legitimate, open-licensed email spam, phishing, and NLP corpora safely.

Sources:
1. Apache SpamAssassin Public Corpus (easy_ham, hard_ham, spam, spam_2)
2. UCI Machine Learning Repository SMS Spam Collection (CC BY 4.0)
3. Open Phishing Email Dataset CSV (CC BY-SA 4.0, Hugging Face mirror)
4. NLTK punkt_tab and stopwords corpora stored locally under data/nltk_data
"""

from __future__ import annotations

import hashlib
import json
import sys
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import httpx
import nltk


PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_settings  # noqa: E402


SPAMASSASSIN_ARCHIVES = [
    ("20030228_easy_ham.tar.bz2", "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2"),
    ("20030228_hard_ham.tar.bz2", "https://spamassassin.apache.org/old/publiccorpus/20030228_hard_ham.tar.bz2"),
    ("20030228_spam.tar.bz2", "https://spamassassin.apache.org/old/publiccorpus/20030228_spam.tar.bz2"),
    ("20050311_spam_2.tar.bz2", "https://spamassassin.apache.org/old/publiccorpus/20050311_spam_2.tar.bz2"),
]

UCI_SMS_URL = "https://archive.ics.uci.edu/ml/machine-learning-databases/00228/smsspamcollection.zip"
PHISHING_CSV_URL = "https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/resolve/main/Phishing_Email.csv"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _download_file(client: httpx.Client, url: str, target_path: Path) -> bool:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if target_path.exists() and target_path.stat().st_size > 0:
        print(f"[skip] Already present: {target_path.name}")
        return True
    print(f"[fetch] {url} -> {target_path.name}")
    with client.stream("GET", url, follow_redirects=True, timeout=120.0) as resp:
        resp.raise_for_status()
        with target_path.open("wb") as out:
            for chunk in resp.iter_bytes(chunk_size=65536):
                out.write(chunk)
    return True


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with tarfile.open(archive_path, "r:bz2") as tf:
        for member in tf.getmembers():
            target = (dest_resolved / member.name).resolve()
            if not str(target).startswith(str(dest_resolved)):
                raise ValueError(f"Blocked unsafe tar member path traversal: {member.name}")
            if member.issym() or member.islnk():
                continue
        tf.extractall(path=dest_resolved, filter="data")


def _safe_extract_zip(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(archive_path, "r") as zf:
        for member in zf.infolist():
            target = (dest_resolved / member.filename).resolve()
            if not str(target).startswith(str(dest_resolved)):
                raise ValueError(f"Blocked unsafe zip member path traversal: {member.filename}")
        zf.extractall(path=dest_resolved)


def download_all(include_phishing_csv: bool = True) -> None:
    settings = get_settings()
    raw_dir = settings.data_dir_path / "raw"
    nltk_dir = settings.nltk_data_path
    raw_dir.mkdir(parents=True, exist_ok=True)
    nltk_dir.mkdir(parents=True, exist_ok=True)

    manifest_entries: list[dict[str, object]] = []
    headers = {"User-Agent": "SentinelMail-Dataset-Loader/1.0"}

    with httpx.Client(headers=headers) as client:
        # 1. Apache SpamAssassin Public Corpus
        sa_dir = raw_dir / "spamassassin"
        sa_dir.mkdir(parents=True, exist_ok=True)
        for filename, url in SPAMASSASSIN_ARCHIVES:
            archive_path = sa_dir / filename
            try:
                _download_file(client, url, archive_path)
                _safe_extract_tar(archive_path, sa_dir)
                manifest_entries.append(
                    {
                        "name": filename,
                        "source": url,
                        "license": "Apache SpamAssassin Public Corpus",
                        "sha256": _sha256_file(archive_path),
                    }
                )
            except Exception as exc:
                print(f"[warn] Could not fetch {filename}: {exc}")

        # 2. UCI SMS Spam Collection (CC BY 4.0)
        uci_dir = raw_dir / "uci_sms"
        uci_zip = uci_dir / "smsspamcollection.zip"
        try:
            _download_file(client, UCI_SMS_URL, uci_zip)
            _safe_extract_zip(uci_zip, uci_dir)
            manifest_entries.append(
                {
                    "name": "smsspamcollection.zip",
                    "source": UCI_SMS_URL,
                    "license": "CC BY 4.0",
                    "sha256": _sha256_file(uci_zip),
                }
            )
        except Exception as exc:
            print(f"[warn] Could not fetch UCI SMS collection: {exc}")

        # 3. Open Phishing Email Dataset CSV (CC BY-SA 4.0)
        if include_phishing_csv:
            phish_csv = raw_dir / "phishing_email" / "Phishing_Email.csv"
            try:
                _download_file(client, PHISHING_CSV_URL, phish_csv)
                manifest_entries.append(
                    {
                        "name": "Phishing_Email.csv",
                        "source": PHISHING_CSV_URL,
                        "license": "CC BY-SA 4.0",
                        "sha256": _sha256_file(phish_csv),
                    }
                )
            except Exception as exc:
                print(f"[warn] Could not fetch Phishing_Email.csv: {exc}")

    # 4. NLTK corpora stored cleanly inside workspace data/nltk_data
    for corpus in ("punkt_tab", "stopwords"):
        try:
            nltk.download(corpus, download_dir=str(nltk_dir), quiet=True)
            print(f"[nltk] Ready: {corpus}")
        except Exception as exc:
            print(f"[warn] NLTK download failed for {corpus}: {exc}")

    manifest_path = raw_dir / "dataset_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "downloaded_at": datetime.now(timezone.utc).isoformat(),
                "datasets": manifest_entries,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"[done] Dataset manifest written to {manifest_path}")


if __name__ == "__main__":
    download_all()

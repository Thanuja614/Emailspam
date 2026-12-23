# Dataset Sources, Licensing & Hygiene Guide

SentinelMail trains exclusively on **legitimate, publicly documented, openly licensed corpora** fetched reproducibly via `scripts/download_datasets.py`. Raw downloads are stored locally in `data/raw/` (excluded from Git via `.gitignore`).

## 1. Datasets Used

| Dataset | License | Format & Contents | Source URL |
|---|---|---|---|
| **Apache SpamAssassin Public Corpus** | Apache SpamAssassin Public Corpus | Raw RFC 5322 emails (`easy_ham`, `hard_ham`, `spam`, `spam_2`) with real MIME headers & bodies | `https://spamassassin.apache.org/old/publiccorpus/` |
| **UCI SMS Spam Collection** | Creative Commons Attribution 4.0 (CC BY 4.0) | Supplemental short-message spam/ham corpus (`SMSSpamCollection`) | `https://archive.ics.uci.edu/ml/machine-learning-databases/00228/smsspamcollection.zip` |
| **Open Phishing Email Dataset** | Creative Commons Attribution-ShareAlike 4.0 (CC BY-SA 4.0) | Aggregated labeled phishing/spam/safe emails (`Phishing_Email.csv`) | `https://huggingface.co/datasets/zefang-liu/phishing-email-dataset` |

## 2. Data Cleaning & Leakage Prevention (`app/ml/dataset_loader.py`)

1. **Email Extraction**: Apache SpamAssassin RFC 5322 files are parsed safely via Python `email.message_from_bytes` combining `Subject` + HTML-stripped plain body text.
2. **Missing Value & Noise Removal**: Rows with null text/labels, malformed class tags, or lengths under 10 characters are discarded cleanly.
3. **Pre-Split SHA-256 Deduplication**: Every normalized lowercase message is hashed via SHA-256 and deduplicated *before* train/test splitting so identical messages from overlapping corpora (e.g., SpamAssassin inside aggregated CSVs) can never appear in both train and holdout test sets.
4. **Leakage Verification**: `split_leakage_free()` enforces stratified 80/20 splitting (`random_state=42`) and explicitly raises `RuntimeError` if any content hash overlaps across splits.

## 3. Safe Handling Precautions

- Historical spam/phishing datasets contain real-world phishing prose and historical URLs.
- `scripts/download_datasets.py` enforces Tar/Zip path-traversal guards (`filter="data"` and resolved target boundary checks).
- Downloaded messages are treated strictly as static text during training and never rendered in browsers or resolved over the network.

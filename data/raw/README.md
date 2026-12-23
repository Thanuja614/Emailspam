# Dataset Acquisition & Licensing Guide (Raw Data Directory)

Do **not** commit large raw email corpora to Git. Use `scripts/download_datasets.py` to download and verify legitimate, open-licensed datasets locally into `data/raw/`:

1. **Apache SpamAssassin Public Corpus**
   - Source: `https://spamassassin.apache.org/old/publiccorpus/`
   - Files: `20030228_easy_ham.tar.bz2`, `20030228_hard_ham.tar.bz2`, `20030228_spam.tar.bz2`, `20050311_spam_2.tar.bz2`
   - Contents: Real-world RFC 5322 email messages (`ham` and `spam`) with headers and MIME parts.
   - License / Terms: Apache SpamAssassin public test corpus. Treat embedded historical URLs strictly as untrusted static text.

2. **UCI SMS Spam Collection (Supplemental Short-Message Corpus)**
   - Source: `https://archive.ics.uci.edu/ml/machine-learning-databases/00228/smsspamcollection.zip`
   - License: Creative Commons Attribution 4.0 International (CC BY 4.0).

3. **Open Phishing & Spam Email Corpus (Hugging Face Mirror)**
   - Source: `https://huggingface.co/datasets/zefang-liu/phishing-email-dataset`
   - License: Creative Commons Attribution-ShareAlike 4.0 (CC BY-SA 4.0).
   - Contents: Aggregated labeled phishing/spam/legitimate emails from Enron, Ling, SpamAssassin, CEAS, and Nazario research sets.

Run the dataset pipeline via:
```bash
python scripts/download_datasets.py
```

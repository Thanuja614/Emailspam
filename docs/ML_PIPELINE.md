# Machine Learning Pipeline Documentation (`docs/ML_PIPELINE.md`)

## 1. End-to-End Pipeline Steps (`app/ml/`)

1. **Dataset Loading (`dataset_loader.py`)**:
   - Ingests real open-licensed corpora (`Apache SpamAssassin Public Corpus`, `UCI SMS Spam Collection` under CC BY 4.0, and `Phishing_Email.csv` under CC BY-SA 4.0).
   - Parses raw RFC 5322 email messages combining subject lines and visible body text.
2. **Data Cleaning & Missing Value Handling**:
   - Drops rows with missing text/labels, malformed class tags, or length < 10 characters; collapses whitespace.
   - Deduplicates globally via lowercase content SHA-256 hash *before* train/test splitting (`28,849` raw records -> `27,151` unique messages after removing `1,101` duplicates).
3. **Leakage-Free Splitting**:
   - Stratified 80/20 split (`21,720` training samples, `5,431` unseen holdout test samples, `random_state=42`).
   - Asserts zero content-hash overlap between training and evaluation sets.
4. **NLP Preprocessing & Tokenization (`text_preprocessor.py`)**:
   - Strips `<script>`, `<style>`, and HTML tags with BeautifulSoup.
   - Removes zero-width Unicode obfuscation characters (`\u200b`, `\ufeff`, etc.) and applies NFKC normalization.
   - Masks volatile URLs (`tok_url`), emails (`tok_email`), currency values (`tok_money`), and numbers (`tok_num`).
   - Tokenizes via NLTK `punkt_tab` (with regex fallback), removes non-signal English stop words while keeping security negations/imperatives, and applies memoized Porter stemming.
5. **Feature Engineering (`feature_engineering.py`)**:
   - Combines a unigram/bigram `TfidfVectorizer(max_features=20000, sublinear_tf=True, min_df=2)` branch with a MinMax-scaled 7-feature lexical branch (`uppercase_ratio`, `digit_ratio`, `exclamation_density`, `currency_mentions`, `url_count`, `zero_width_chars`, `html_tag_density`) inside a Scikit-learn `FeatureUnion`.
   - Total sparse feature matrix width: `20,007` dimensions, fitted strictly on `X_train`.
6. **Multi-Algorithm Training & Comparison (`trainer.py`)**:
   - Trains **Multinomial Naive Bayes**, **Logistic Regression (Balanced L2)**, and **Random Forest** on identical feature representations.
7. **Serialization & Integrity (`registry.py`)**:
   - Serializes each standalone `Pipeline` with `joblib`, computes SHA-256 digests, writes `models/model_manifest.json`, and enforces checksum verification prior to loading.
8. **Inference & Explainability (`predictor.py`)**:
   - Thread-safe cached inference outputting `prediction_label`, `spam_probability`, statistical `model_confidence`, and top contributing sparse TF-IDF tokens.

## 2. Verified Holdout Test Evaluation Results

Evaluated strictly on the `5,431` unseen holdout test samples:

| Algorithm | Accuracy | Precision | Recall | F1-Score | ROC-AUC | Confusion Matrix `[[TN, FP], [FN, TP]]` | Active |
|---|---|---|---|---|---|---|---|
| **Logistic Regression (Balanced L2)** | **97.40%** | **95.69%** | **96.49%** | **96.09%** | **0.9955** | `[[3559, 78], [63, 1731]]` | **Yes** |
| **Random Forest (120 Trees)** | 95.93% | 97.07% | 90.41% | 93.62% | 0.9924 | `[[3588, 49], [172, 1622]]` | No |
| **Multinomial Naive Bayes** | 95.65% | 95.40% | 91.25% | 93.28% | 0.9898 | `[[3558, 79], [157, 1637]]` | No |

## 3. Confidence vs Security Certainty

Statistical ML confidence (`max(p, 1-p) * 100`) only reflects proximity to the classifier's decision hyperplane based on text patterns. In `app/services/risk_scorer.py`, security certainty incorporates header authentication (`SPF`, `DKIM`, `DMARC`), static URL analysis, and attachment forensics—ensuring a politely worded email carrying a malicious URL or disguised `.pdf.exe` attachment still escalates to `High Risk / Potential Phishing`.

## 4. Decision-Threshold Sensitivity Calibration (`app/ml/calibrator.py`)

`evaluate_threshold_sweep(y_true, y_prob, thresholds=..., min_recall_target=0.90)` sweeps candidate probability cutoffs over held-out classifier probabilities without retraining or mutating artifacts, reporting per-threshold `accuracy`, `precision`, `recall`, `f1_score`, `false_positive_rate`, `false_negative_rate`, plus `best_f1_threshold` and `high_recall_threshold`.

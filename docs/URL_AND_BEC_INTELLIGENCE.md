# URL De-obfuscation, BEC Profiling & Typosquat Intelligence (`app/intelligence/`)

## 1. Open-Redirect & Base64 Parameter Unpacker (`redirect_unpacker.py`)

Unwraps chained tracking or open-redirect query parameters (`url`, `next`, `redirect`, `dest`, `continue`, etc.), including URL-safe Base64 encoded HTTP targets up to a bounded recursion depth (`max_depth=4`), producing strictly defanged `hxxp://` chains without external network resolution.

## 2. Obfuscated URI & IPv4 Normalizer (`obfuscated_uri.py`)

Detects inline scriptable schemes (`javascript:`, `vbscript:`, `data:`) alongside decimal DWORD (`http://3325256705`), octal dotted (`http://0306.0063.0144.0001`), and hexadecimal IPv4 obfuscation.

## 3. BEC Pretext Profiler (`bec_profiler.py`)

Scores financial wire diversion cues (IBAN/SWIFT/routing changes, gift card requests) compounded with executive secrecy pressure.

## 4. Damerau-Levenshtein Typosquat Scorer (`typosquat_scorer.py`)

Measures optimal transposition-aware edit distance and normalized string similarity against protected enterprise and payment brands.

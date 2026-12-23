# Static Attachment Deep Forensics Guide (`app/analyzers/`)

All analyzers inspect untrusted uploaded attachment bytes purely in memory—never writing extracted binaries to disk, invoking native parsers, or executing macros.

## 1. Engine Modules

- **Magic-Byte Classifier (`app/analyzers/magic_bytes.py`)**: Compares claimed filename suffixes against binary headers (`MZ`, `\x7fELF`, `%PDF-`, `PK\x03\x04`, `{\rtf`, Mach-O, HTML/SVG).
- **Archive Manifest Inspector (`app/analyzers/archive_inspector.py`)**: Inspects ZIP central directories in `io.BytesIO`, detects path traversal (`..`), nested archives, executable payload entries, and ZIP-bomb compression ratios (`> 50x` or `> 100 MB` decompressed).
- **PDF Active-Trigger Scanner (`app/analyzers/pdf_inspector.py`)**: Scans bounded raw PDF byte windows (`2 MB`) for `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, and `/URI`.
- **Office / RTF Static Scanner (`app/analyzers/office_inspector.py`)**: Detects `vbaProject.bin` VBA macro projects, `TargetMode="External"` OOXML relationships, and RTF `\objdata` / `\objupdate` / `Equation.3` signatures.

## 2. REST Endpoint

- `POST /api/v1/analyzers/inspect-attachment` (Authenticated, CSRF-protected, rate-limited):
  - Accepts multipart upload field `file` (`<= MAX_EML_UPLOAD_BYTES`).
  - Returns `StaticAttachmentTriageOut` with SHA-256 digest, composite `risk_score`, `risk_verdict`, sub-engine results, and writes `ATTACHMENT_STATIC_TRIAGED` to `AuditLog`.

"""RFC 5322 email parser for pasted raw text and untrusted .eml file uploads.

Security invariants:
- Never writes attachment payloads to disk or executes attachment contents.
- Bounds MIME recursion/part traversal to guard against MIME-bomb denial of service.
- Treats every header, body, and filename strictly as untrusted input.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser, Parser
from email.utils import parseaddr
from pathlib import PurePosixPath

from app.exceptions import UploadSecurityError
from app.security.sanitizer import sanitize_filename, sanitize_html_excerpt, sanitize_plain_text


_SPF_RE = re.compile(r"(?i)\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b")
_DKIM_RE = re.compile(r"(?i)\bdkim=(pass|fail|neutral|none|policy|temperror|permerror)\b")
_DMARC_RE = re.compile(r"(?i)\bdmarc=(pass|fail|bestguesspass|none|temperror|permerror)\b")
_RECEIVED_SPF_RE = re.compile(r"(?i)^\s*(pass|fail|softfail|neutral|none)\b")
_LOOKS_LIKE_HEADER_RE = re.compile(r"^[A-Za-z0-9-]{2,32}:\s+\S", re.MULTILINE)
_HOP_FROM_RE = re.compile(r"(?i)\bfrom\s+([^\s\(\);]+)")
_HOP_BY_RE = re.compile(r"(?i)\bby\s+([^\s\(\);]+)")
_HOP_WITH_RE = re.compile(r"(?i)\bwith\s+([A-Za-z0-9_-]+)")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RFC1918_OR_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)

# Executable, script, and macro-capable container extensions flagged as elevated risk.
HIGH_RISK_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".ps1", ".psm1", ".msi", ".msp", ".hta", ".cpl", ".dll", ".iso",
    ".img", ".vhd", ".vhdx", ".lnk", ".reg", ".jar", ".chm",
}
MODERATE_RISK_EXTENSIONS = {
    ".html", ".htm", ".svg", ".docm", ".xlsm", ".pptm", ".zip", ".rar", ".7z", ".gz",
}
BENIGN_DOC_EXTENSIONS = {".pdf", ".docx", ".xlsx", ".pptx", ".txt", ".csv", ".png", ".jpg"}


@dataclass(frozen=True)
class ReceivedHop:
    """Chronological SMTP relay hop parsed from a single Received header."""

    hop_index: int
    from_host: str
    by_host: str
    with_protocol: str
    ip_addresses: list[str]
    is_private_or_loopback: bool
    timestamp_raw: str
    raw_summary: str


@dataclass(frozen=True)
class HeaderForensicsResult:
    """Focused header & SMTP relay analysis output for raw header triage."""

    sender_name: str
    sender_email: str
    sender_domain: str
    reply_to_email: str
    return_path_email: str
    subject: str
    message_id: str
    auth_spf: str
    auth_dkim: str
    auth_dmarc: str
    reply_to_mismatch: bool
    return_path_mismatch: bool
    hops: list[ReceivedHop]


@dataclass(frozen=True)
class ParsedAttachment:
    """Forensic metadata extracted strictly in memory for a MIME attachment."""

    filename: str
    content_type: str
    size_bytes: int
    sha256_digest: str
    shannon_entropy: float
    has_double_extension: bool
    is_executable_risk: bool
    risk_score: float
    risk_reason: str


@dataclass(frozen=True)
class ParsedEmail:
    """Normalized immutable representation of an analyzed email message."""

    source_type: str
    source_filename: str | None
    content_sha256: str
    sender_name: str
    sender_email: str
    sender_domain: str
    reply_to_email: str
    return_path_email: str
    subject: str
    date_header: str
    message_id: str
    auth_spf: str
    auth_dkim: str
    auth_dmarc: str
    received_hops: int
    plain_body: str
    html_body: str
    combined_body_text: str
    body_excerpt: str
    attachments: list[ParsedAttachment] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)


def compute_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 to 8.0 bits/byte) to detect encrypted/packed payloads."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    # Encrypted, compressed, or packed executables typically exceed ~7.2 bits/byte.
    for count in counts.values():
        prob = count / total
        entropy -= prob * math.log2(prob)
    return round(entropy, 3)


def _extract_address_parts(header_value: str | None) -> tuple[str, str, str]:
    """Return (display_name, normalized_email, domain) from an RFC 5322 address header."""
    if not header_value:
        return "", "", ""
    # parseaddr safely isolates display name vs mailbox even when quotes contain brand names.
    display_name, addr = parseaddr(str(header_value))
    clean_name = sanitize_plain_text(display_name, max_length=180)
    clean_addr = sanitize_plain_text(addr, max_length=300).lower()
    domain = clean_addr.rsplit("@", 1)[1] if "@" in clean_addr else ""
    return clean_name, clean_addr, domain


def _parse_auth_results(msg: EmailMessage) -> tuple[str, str, str]:
    """Extract SPF, DKIM, and DMARC verification statuses from mail headers."""
    # Concatenate all Authentication-Results hops because upstream MX servers may append separate headers.
    auth_headers = [str(val) for val in msg.get_all("Authentication-Results", [])]
    combined = " ".join(auth_headers)

    spf_match = _SPF_RE.search(combined)
    dkim_match = _DKIM_RE.search(combined)
    dmarc_match = _DMARC_RE.search(combined)

    spf = spf_match.group(1).lower() if spf_match else "absent"
    if spf == "absent":
        # Fall back to legacy Received-SPF headers when Authentication-Results omits SPF.
        rec_spf = msg.get("Received-SPF")
        if rec_spf:
            rec_match = _RECEIVED_SPF_RE.search(str(rec_spf))
            if rec_match:
                spf = rec_match.group(1).lower()

    dkim = dkim_match.group(1).lower() if dkim_match else "absent"
    dmarc = dmarc_match.group(1).lower() if dmarc_match else "absent"
    return spf, dkim, dmarc


def parse_received_hops(msg: EmailMessage) -> list[ReceivedHop]:
    """Parse Received headers in chronological origin-to-destination order."""
    raw_headers = [str(val) for val in msg.get_all("Received", [])]
    if not raw_headers:
        return []

    # Mail servers prepend new Received headers at the top, so reversing reconstructs transit order.
    hops: list[ReceivedHop] = []
    for idx, raw in enumerate(reversed(raw_headers), start=1):
        compact = sanitize_plain_text(raw, max_length=400)
        from_m = _HOP_FROM_RE.search(compact)
        by_m = _HOP_BY_RE.search(compact)
        with_m = _HOP_WITH_RE.search(compact)

        ips: list[str] = []
        has_private = False
        for cand in _IPV4_RE.findall(compact):
            try:
                ip_obj = ipaddress.ip_address(cand)
                if cand not in ips:
                    ips.append(cand)
                if ip_obj.is_loopback or any(ip_obj in net for net in _RFC1918_OR_LOCAL_NETS):
                    has_private = True
            except ValueError:
                continue

        ts_part = compact.rsplit(";", 1)[1].strip() if ";" in compact else ""
        hops.append(
            ReceivedHop(
                hop_index=idx,
                from_host=from_m.group(1) if from_m else "unknown",
                by_host=by_m.group(1) if by_m else "unknown",
                with_protocol=with_m.group(1).upper() if with_m else "SMTP",
                ip_addresses=ips,
                is_private_or_loopback=has_private,
                timestamp_raw=ts_part[:80],
                raw_summary=compact[:260],
            )
        )
    return hops


def _inspect_attachment_metadata(part: EmailMessage, raw_payload: bytes) -> ParsedAttachment:
    """Inspect attachment metadata in memory without persisting or executing payload bytes."""
    raw_name = part.get_filename() or "unnamed_attachment.bin"
    filename = sanitize_filename(raw_name, fallback="unnamed_attachment.bin")
    content_type = sanitize_plain_text(part.get_content_type(), max_length=120).lower()
    sha256_digest = hashlib.sha256(raw_payload).hexdigest()
    entropy = compute_shannon_entropy(raw_payload)

    suffixes = [ext.lower() for ext in PurePosixPath(filename).suffixes]
    final_ext = suffixes[-1] if suffixes else ""
    # Double-extension trick: e.g. "invoice.pdf.exe" or "report.docx.js".
    has_double_ext = (
        len(suffixes) >= 2
        and suffixes[-2] in BENIGN_DOC_EXTENSIONS
        and final_ext in (HIGH_RISK_EXTENSIONS | MODERATE_RISK_EXTENSIONS)
    )
    is_exec = final_ext in HIGH_RISK_EXTENSIONS or has_double_ext

    risk_score = 0.0
    reasons: list[str] = []

    if has_double_ext:
        risk_score += 75.0
        reasons.append(f"Masquerading double extension ({''.join(suffixes[-2:])})")
    if final_ext in HIGH_RISK_EXTENSIONS:
        risk_score += 70.0
        reasons.append(f"High-risk executable or script extension ({final_ext})")
    elif final_ext in MODERATE_RISK_EXTENSIONS:
        risk_score += 35.0
        reasons.append(f"Potentially active/archive container extension ({final_ext})")

    # Catch executable MIME declarations even when extension is ambiguous or omitted.
    if content_type in {"application/x-msdownload", "application/x-dosexec", "text/javascript"}:
        risk_score += 20.0
        reasons.append(f"Risky declared MIME type ({content_type})")

    if entropy >= 7.2 and len(raw_payload) >= 512:
        risk_score += 15.0
        reasons.append(f"High payload entropy ({entropy:.2f} bits/byte) suggesting packed/encrypted content")

    # Never persist raw attachment bytes; return strictly forensic metadata descriptors.
    risk_score = min(100.0, round(risk_score, 1))
    reason_text = "; ".join(reasons) if reasons else "Standard non-executable attachment metadata."
    return ParsedAttachment(
        filename=filename,
        content_type=content_type,
        size_bytes=len(raw_payload),
        sha256_digest=sha256_digest,
        shannon_entropy=entropy,
        has_double_extension=has_double_ext,
        is_executable_risk=is_exec,
        risk_score=risk_score,
        risk_reason=reason_text[:500],
    )


def _decode_part_text(part: EmailMessage) -> str:
    """Safely decode a text/* MIME part payload with charset fallback."""
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            return content.decode("utf-8", errors="replace")
    except Exception:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            charset = part.get_content_charset() or "utf-8"
            try:
                return payload.decode(charset, errors="replace")
            except LookupError:
                return payload.decode("utf-8", errors="replace")
    raw = part.get_payload()
    return raw if isinstance(raw, str) else ""


def _walk_message_parts(
    msg: EmailMessage,
    max_parts: int,
) -> tuple[list[str], list[str], list[ParsedAttachment], list[str]]:
    """Safely walk MIME hierarchy up to max_parts to prevent nested MIME exhaustion."""
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[ParsedAttachment] = []
    warnings: list[str] = []
    part_count = 0

    for part in msg.walk():
        part_count += 1
        if part_count > max_parts:
            raise UploadSecurityError(
                f"Email MIME structure exceeded maximum allowed part count ({max_parts})."
            )

        if part.is_multipart():
            continue

        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        ctype = (part.get_content_type() or "text/plain").lower()

        if disposition == "attachment" or filename:
            raw_bytes = part.get_payload(decode=True)
            if raw_bytes is None:
                text_payload = part.get_payload()
                raw_bytes = text_payload.encode("utf-8", errors="replace") if isinstance(text_payload, str) else b""
            attachments.append(_inspect_attachment_metadata(part, raw_bytes))
            continue

        if ctype == "text/plain":
            plain_parts.append(_decode_part_text(part))
        elif ctype == "text/html":
            html_parts.append(_decode_part_text(part))
        else:
            warnings.append(f"Skipped inline non-text MIME part ({ctype}).")

    return plain_parts, html_parts, attachments, warnings


class EmailParserService:
    """Parses uploaded .eml streams and pasted raw email text into ParsedEmail objects."""

    def __init__(self, max_mime_parts: int = 64) -> None:
        self.max_mime_parts = max_mime_parts

    def parse_eml_bytes(self, payload: bytes, source_filename: str) -> ParsedEmail:
        """Parse an untrusted .eml byte stream using RFC 5322 policy."""
        content_sha256 = hashlib.sha256(payload).hexdigest()
        msg = BytesParser(policy=policy.default).parsebytes(payload)
        return self._build_parsed_email(
            msg=msg,
            source_type="eml_upload",
            source_filename=source_filename,
            content_sha256=content_sha256,
        )

    def parse_raw_text(
        self,
        raw_email: str,
        *,
        subject_override: str | None = None,
        sender_override: str | None = None,
    ) -> ParsedEmail:
        """Parse pasted email content, handling both full RFC 5322 headers and plain snippets."""
        normalized_raw = raw_email.strip()
        content_sha256 = hashlib.sha256(normalized_raw.encode("utf-8", errors="replace")).hexdigest()

        has_headers = bool(_LOOKS_LIKE_HEADER_RE.match(normalized_raw))
        if has_headers:
            msg = Parser(policy=policy.default).parsestr(normalized_raw)
        else:
            # Synthesize a clean EmailMessage wrapper when user pastes body text directly.
            msg = EmailMessage(policy=policy.default)
            msg["Subject"] = subject_override or "(Pasted Email Snippet)"
            if sender_override:
                msg["From"] = sender_override
            msg.set_content(normalized_raw)

        if subject_override and not msg.get("Subject"):
            msg["Subject"] = subject_override
        if sender_override and not msg.get("From"):
            msg["From"] = sender_override

        return self._build_parsed_email(
            msg=msg,
            source_type="pasted_text",
            source_filename=None,
            content_sha256=content_sha256,
        )

    def inspect_headers_only(self, raw_headers: str) -> HeaderForensicsResult:
        """Inspect raw RFC 5322 email headers for sender alignment, auth status, and SMTP hops."""
        msg = Parser(policy=policy.default).parsestr(raw_headers.strip())
        sender_name, sender_email, sender_domain = _extract_address_parts(msg.get("From"))
        _, reply_to_email, _ = _extract_address_parts(msg.get("Reply-To"))
        _, return_path_email, _ = _extract_address_parts(msg.get("Return-Path"))
        spf, dkim, dmarc = _parse_auth_results(msg)
        reply_dom = reply_to_email.rsplit("@", 1)[1] if "@" in reply_to_email else ""
        return_dom = return_path_email.rsplit("@", 1)[1] if "@" in return_path_email else ""

        return HeaderForensicsResult(
            sender_name=sender_name,
            sender_email=sender_email,
            sender_domain=sender_domain,
            reply_to_email=reply_to_email,
            return_path_email=return_path_email,
            subject=sanitize_plain_text(msg.get("Subject"), max_length=500) or "(No Subject)",
            message_id=sanitize_plain_text(msg.get("Message-ID"), max_length=250),
            auth_spf=spf,
            auth_dkim=dkim,
            auth_dmarc=dmarc,
            reply_to_mismatch=bool(sender_domain and reply_dom and sender_domain != reply_dom),
            return_path_mismatch=bool(sender_domain and return_dom and sender_domain != return_dom),
            hops=parse_received_hops(msg),
        )

    def _build_parsed_email(
        self,
        *,
        msg: EmailMessage,
        source_type: str,
        source_filename: str | None,
        content_sha256: str,
    ) -> ParsedEmail:
        sender_name, sender_email, sender_domain = _extract_address_parts(msg.get("From"))
        _, reply_to_email, _ = _extract_address_parts(msg.get("Reply-To"))
        _, return_path_email, _ = _extract_address_parts(msg.get("Return-Path"))

        subject = sanitize_plain_text(msg.get("Subject"), max_length=500) or "(No Subject)"
        date_header = sanitize_plain_text(msg.get("Date"), max_length=120)
        message_id = sanitize_plain_text(msg.get("Message-ID"), max_length=250)
        spf, dkim, dmarc = _parse_auth_results(msg)
        received_hops = len(msg.get_all("Received", []))

        plain_parts, html_parts, attachments, warnings = _walk_message_parts(
            msg, max_parts=self.max_mime_parts
        )
        plain_body = "\n".join(part.strip() for part in plain_parts if part.strip())
        html_body = "\n".join(part.strip() for part in html_parts if part.strip())

        if plain_body:
            combined_text = plain_body
        elif html_body:
            combined_text = sanitize_html_excerpt(html_body, max_length=50_000)
        else:
            combined_text = ""

        excerpt = sanitize_html_excerpt(combined_text or html_body, max_length=1200)

        return ParsedEmail(
            source_type=source_type,
            source_filename=source_filename,
            content_sha256=content_sha256,
            sender_name=sender_name,
            sender_email=sender_email,
            sender_domain=sender_domain,
            reply_to_email=reply_to_email,
            return_path_email=return_path_email,
            subject=subject,
            date_header=date_header,
            message_id=message_id,
            auth_spf=spf,
            auth_dkim=dkim,
            auth_dmarc=dmarc,
            received_hops=received_hops,
            plain_body=plain_body,
            html_body=html_body,
            combined_body_text=combined_text,
            body_excerpt=excerpt,
            attachments=attachments,
            parse_warnings=warnings,
        )

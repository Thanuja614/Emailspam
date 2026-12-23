"""End-to-end email analysis orchestrator coordinating parsing, ML, URL, phishing, risk, and DB."""

from __future__ import annotations

import json
import time
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.ml.predictor import SpamPredictor, get_spam_predictor
from app.models.analysis import (
    AttachmentIndicator,
    EmailAnalysis,
    ThreatSignal,
    UrlIndicator,
)
from app.models.ml_model import ModelRegistryRecord
from app.models.user import User
from app.schemas.analysis import (
    AttachmentIndicatorOut,
    EmailAnalysisDetailOut,
    ThreatSignalOut,
    TokenContributionOut,
    UrlIndicatorOut,
)
from app.services.auth_service import record_audit_event
from app.services.domain_policy_service import DomainPolicyService
from app.services.email_parser import EmailParserService, ParsedEmail
from app.services.phishing_detector import DetectedSignal, PhishingDetectorService
from app.services.risk_scorer import RiskScoringEngine
from app.services.text_preprocessor import TextPreprocessor
from app.services.url_analyzer import UrlAnalyzerService


class AnalysisOrchestrator:
    """Coordinates every detection engine cleanly into a transactional EmailAnalysis record."""

    def __init__(self, predictor: SpamPredictor | None = None) -> None:
        settings = get_settings()
        self.parser = EmailParserService(max_mime_parts=settings.MAX_MIME_PARTS)
        self.preprocessor = TextPreprocessor(nltk_data_dir=settings.nltk_data_path)
        self.url_analyzer = UrlAnalyzerService(max_urls=settings.MAX_ANALYSIS_URLS)
        self.phishing_detector = PhishingDetectorService(preprocessor=self.preprocessor)
        self.risk_scorer = RiskScoringEngine()
        self.predictor = predictor or get_spam_predictor()

    def analyze_raw_text(
        self,
        db: Session,
        *,
        user: User,
        raw_email: str,
        subject_override: str | None = None,
        sender_override: str | None = None,
        ip_address: str = "unknown",
    ) -> EmailAnalysisDetailOut:
        parsed = self.parser.parse_raw_text(
            raw_email,
            subject_override=subject_override,
            sender_override=sender_override,
        )
        return self._run_and_persist(db=db, user=user, parsed=parsed, ip_address=ip_address)

    def analyze_eml_bytes(
        self,
        db: Session,
        *,
        user: User,
        payload: bytes,
        safe_filename: str,
        ip_address: str = "unknown",
    ) -> EmailAnalysisDetailOut:
        parsed = self.parser.parse_eml_bytes(payload=payload, source_filename=safe_filename)
        return self._run_and_persist(db=db, user=user, parsed=parsed, ip_address=ip_address)

    def _run_and_persist(
        self,
        *,
        db: Session,
        user: User,
        parsed: ParsedEmail,
        ip_address: str,
    ) -> EmailAnalysisDetailOut:
        start = time.perf_counter()

        # 1. Inspect URLs and phishing/social-engineering cues statically.
        url_result = self.url_analyzer.analyze_email_urls(parsed.plain_body, parsed.html_body)
        phishing_result = self.phishing_detector.evaluate(parsed)

        # 2. Scan suspicious content phrases and merge non-duplicate content signals.
        phrase_matches = self.preprocessor.scan_suspicious_phrases(
            parsed.subject, parsed.combined_body_text
        )
        all_signals = list(phishing_result.signals)
        existing_names = {sig.indicator_name for sig in all_signals}
        for match in phrase_matches:
            ind_name = f"keyword_{match.pattern_name}"
            if ind_name not in existing_names:
                existing_names.add(ind_name)
                all_signals.append(
                    DetectedSignal(
                        category=match.category,
                        severity="medium",
                        indicator_name=ind_name,
                        matched_excerpt=match.matched_text,
                        weight=10.0,
                        explanation=f"Detected suspicious phrase matching '{match.pattern_name.replace('_', ' ')}' pattern.",
                    )
                )

        # 3. Check administrator sender domain policy and ML spam classifier.
        policy_record = DomainPolicyService.lookup_sender_policy(db, parsed.sender_domain)
        policy_type = policy_record.policy_type if policy_record else None
        if policy_record is not None:
            all_signals.append(
                DetectedSignal(
                    category="domain_policy",
                    severity="critical" if policy_type == "block" else "info",
                    indicator_name=f"sender_domain_{policy_type}listed",
                    matched_excerpt=policy_record.domain,
                    weight=40.0 if policy_type == "block" else 0.0,
                    explanation=(
                        f"Sender domain matches administrator {policy_type}list entry"
                        + (f" ({policy_record.notes})." if policy_record.notes else ".")
                    ),
                )
            )

        active_model_row = db.scalar(
            select(ModelRegistryRecord).where(ModelRegistryRecord.is_active.is_(True))
        )
        ml_result = self.predictor.predict(
            subject=parsed.subject,
            body_text=parsed.combined_body_text,
            model_version_id=active_model_row.id if active_model_row else None,
        )

        # 4. Synthesize composite score and separate statistical confidence from security certainty.
        risk = self.risk_scorer.score(
            parsed=parsed,
            ml_result=ml_result,
            phishing=phishing_result,
            url_result=url_result,
            domain_policy=policy_type,
        )

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        attachment_risk = max((att.risk_score for att in parsed.attachments), default=0.0)
        analysis_uuid = str(uuid.uuid4())

        # 5. Persist parent analysis + child forensic indicator rows atomically.
        record = EmailAnalysis(
            analysis_uuid=analysis_uuid,
            user_id=user.id,
            model_version_id=ml_result.model_version_id,
            source_type=parsed.source_type,
            source_filename=parsed.source_filename,
            content_sha256=parsed.content_sha256,
            sender_name=parsed.sender_name[:200],
            sender_email=parsed.sender_email[:320],
            sender_domain=parsed.sender_domain[:255],
            reply_to_email=parsed.reply_to_email[:320],
            return_path_email=parsed.return_path_email[:320],
            subject=parsed.subject[:500],
            auth_spf=parsed.auth_spf,
            auth_dkim=parsed.auth_dkim,
            auth_dmarc=parsed.auth_dmarc,
            received_hops=parsed.received_hops,
            body_excerpt=parsed.body_excerpt,
            ml_prediction=ml_result.prediction_label,
            ml_spam_probability=ml_result.spam_probability,
            ml_confidence=ml_result.model_confidence,
            ml_model_name=ml_result.model_name,
            top_spam_tokens_json=json.dumps(ml_result.top_tokens),
            phishing_score=phishing_result.phishing_score,
            url_risk_score=url_result.aggregate_url_risk,
            sender_risk_score=phishing_result.sender_risk_score,
            attachment_risk_score=attachment_risk,
            composite_risk_score=risk.composite_risk_score,
            risk_level=risk.risk_level,
            security_certainty=risk.security_certainty,
            certainty_note=risk.certainty_note,
            executive_summary=risk.executive_summary,
            recommendations_json=json.dumps(risk.recommendations),
            processing_ms=elapsed_ms,
        )
        db.add(record)
        db.flush()

        for u in url_result.urls:
            db.add(
                UrlIndicator(
                    analysis_id=record.id,
                    raw_url=u.raw_url[:2000],
                    defanged_url=u.defanged_url[:2000],
                    domain=u.domain[:255],
                    registered_domain=u.registered_domain[:255],
                    scheme=u.scheme[:20],
                    is_ip_literal=u.is_ip_literal,
                    is_shortener=u.is_shortener,
                    is_punycode=u.is_punycode,
                    has_anchor_mismatch=u.has_anchor_mismatch,
                    spoof_target_brand=u.spoof_target_brand,
                    risk_score=u.risk_score,
                    reasons_json=json.dumps(u.reasons),
                )
            )

        for att in parsed.attachments:
            db.add(
                AttachmentIndicator(
                    analysis_id=record.id,
                    filename=att.filename[:255],
                    content_type=att.content_type[:120],
                    size_bytes=att.size_bytes,
                    sha256_digest=att.sha256_digest,
                    shannon_entropy=att.shannon_entropy,
                    has_double_extension=att.has_double_extension,
                    is_executable_risk=att.is_executable_risk,
                    risk_score=att.risk_score,
                    risk_reason=att.risk_reason[:500],
                )
            )

        for sig in all_signals:
            db.add(
                ThreatSignal(
                    analysis_id=record.id,
                    category=sig.category[:60],
                    severity=sig.severity[:20],
                    indicator_name=sig.indicator_name[:120],
                    matched_excerpt=sig.matched_excerpt[:300],
                    weight=sig.weight,
                    explanation=sig.explanation,
                )
            )

        record_audit_event(
            db,
            action="EMAIL_ANALYZED",
            actor_username=user.username,
            user_id=user.id,
            resource_type="email_analysis",
            resource_id=analysis_uuid,
            ip_address=ip_address,
            status="success",
            details=f"Risk={risk.risk_level} ({risk.composite_risk_score}/100), ML={ml_result.prediction_label}",
        )
        db.commit()
        db.refresh(record)
        return analysis_orm_to_detail(record)


def analysis_orm_to_detail(record: EmailAnalysis) -> EmailAnalysisDetailOut:
    """Convert a hydrated EmailAnalysis ORM object into a safe Pydantic detail DTO."""
    top_tokens = [
        TokenContributionOut(**tok)
        for tok in json.loads(record.top_spam_tokens_json or "[]")
    ]
    recommendations = list(json.loads(record.recommendations_json or "[]"))

    urls = [
        UrlIndicatorOut(
            id=u.id,
            defanged_url=u.defanged_url,
            domain=u.domain,
            registered_domain=u.registered_domain,
            scheme=u.scheme,
            is_ip_literal=u.is_ip_literal,
            is_shortener=u.is_shortener,
            is_punycode=u.is_punycode,
            has_anchor_mismatch=u.has_anchor_mismatch,
            spoof_target_brand=u.spoof_target_brand,
            risk_score=u.risk_score,
            reasons=list(json.loads(u.reasons_json or "[]")),
        )
        for u in record.urls
    ]

    attachments = [AttachmentIndicatorOut.model_validate(att) for att in record.attachments]
    signals = [ThreatSignalOut.model_validate(sig) for sig in record.signals]

    return EmailAnalysisDetailOut(
        analysis_uuid=record.analysis_uuid,
        source_type=record.source_type,
        source_filename=record.source_filename,
        content_sha256=record.content_sha256,
        sender_name=record.sender_name,
        sender_email=record.sender_email,
        sender_domain=record.sender_domain,
        reply_to_email=record.reply_to_email,
        return_path_email=record.return_path_email,
        subject=record.subject,
        auth_spf=record.auth_spf,
        auth_dkim=record.auth_dkim,
        auth_dmarc=record.auth_dmarc,
        received_hops=record.received_hops,
        body_excerpt=record.body_excerpt,
        ml_prediction=record.ml_prediction,
        ml_spam_probability=record.ml_spam_probability,
        ml_confidence=record.ml_confidence,
        ml_model_name=record.ml_model_name,
        top_spam_tokens=top_tokens,
        phishing_score=record.phishing_score,
        url_risk_score=record.url_risk_score,
        sender_risk_score=record.sender_risk_score,
        attachment_risk_score=record.attachment_risk_score,
        composite_risk_score=record.composite_risk_score,
        risk_level=record.risk_level,
        security_certainty=record.security_certainty,
        certainty_note=record.certainty_note,
        executive_summary=record.executive_summary,
        recommendations=recommendations,
        processing_ms=record.processing_ms,
        created_at=record.created_at,
        urls=urls,
        attachments=attachments,
        signals=signals,
    )

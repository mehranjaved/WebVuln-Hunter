"""Explicit deletion helpers for relational assessment data."""
from sqlalchemy.orm import Session

from app.models import (
    AnalystNote, Assessment, Evidence, Finding, FrameworkMapping,
    RetestRecord, Target,
)


def delete_target_history(db: Session, target: Target) -> None:
    """Delete a target and all dependent assessment records in FK-safe order.

    Audit logs are intentionally retained. Explicit child deletion keeps
    behavior consistent across SQLite and PostgreSQL even where legacy
    foreign-key constraints do not declare ON DELETE CASCADE.
    """
    assessment_ids = [
        row[0] for row in db.query(Assessment.id).filter_by(target_id=target.id).all()
    ]
    if assessment_ids:
        finding_ids = [
            row[0] for row in db.query(Finding.id)
            .filter(Finding.assessment_id.in_(assessment_ids)).all()
        ]
        db.query(Evidence).filter(Evidence.assessment_id.in_(assessment_ids)).delete(synchronize_session=False)
        if finding_ids:
            db.query(AnalystNote).filter(AnalystNote.finding_id.in_(finding_ids)).delete(synchronize_session=False)
            db.query(RetestRecord).filter(RetestRecord.finding_id.in_(finding_ids)).delete(synchronize_session=False)
            db.query(FrameworkMapping).filter(FrameworkMapping.finding_id.in_(finding_ids)).delete(synchronize_session=False)
            db.query(Finding).filter(Finding.id.in_(finding_ids)).delete(synchronize_session=False)
        db.query(Assessment).filter(Assessment.id.in_(assessment_ids)).delete(synchronize_session=False)
    db.delete(target)

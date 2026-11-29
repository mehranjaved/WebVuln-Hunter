from datetime import datetime, timezone
from sqlalchemy import String, Text, DateTime, ForeignKey, Integer, Float, Boolean
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

def now(): return datetime.now(timezone.utc)

class User(Base):
    __tablename__='users'
    id: Mapped[int]=mapped_column(primary_key=True)
    username: Mapped[str]=mapped_column(String(80), unique=True, index=True)
    password_hash: Mapped[str]=mapped_column(String(300))
    role: Mapped[str]=mapped_column(String(20), default='viewer')
    is_active: Mapped[bool]=mapped_column(Boolean, default=True, nullable=False)
    mfa_secret_encrypted: Mapped[str|None]=mapped_column(String(500), nullable=True)
    mfa_enabled: Mapped[bool]=mapped_column(Boolean, default=False, nullable=False)
    session_version: Mapped[int]=mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)

class Target(Base):
    __tablename__='targets'
    id: Mapped[int]=mapped_column(primary_key=True)
    name: Mapped[str]=mapped_column(String(120))
    base_url: Mapped[str]=mapped_column(String(500), unique=True)
    owner: Mapped[str]=mapped_column(String(160))
    authorization_ref: Mapped[str]=mapped_column(String(300))
    scope_paths: Mapped[str]=mapped_column(Text, default='/')
    excluded_paths: Mapped[str]=mapped_column(Text, default='')
    lab_mode: Mapped[bool]=mapped_column(Boolean, default=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)
    assessments: Mapped[list['Assessment']]=relationship(back_populates='target', cascade='all, delete-orphan')

class Assessment(Base):
    __tablename__='assessments'
    id: Mapped[int]=mapped_column(primary_key=True)
    target_id: Mapped[int]=mapped_column(ForeignKey('targets.id'))
    status: Mapped[str]=mapped_column(String(30), default='queued')
    profile: Mapped[str]=mapped_column(String(40), default='passive')
    started_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)
    completed_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str|None]=mapped_column(Text, nullable=True)
    progress: Mapped[int]=mapped_column(Integer, default=0)
    progress_message: Mapped[str]=mapped_column(String(240), default='Queued')
    cancel_requested: Mapped[bool]=mapped_column(Boolean, default=False)
    target: Mapped[Target]=relationship(back_populates='assessments')
    findings: Mapped[list['Finding']]=relationship(back_populates='assessment', cascade='all, delete-orphan')

class Finding(Base):
    __tablename__='findings'
    id: Mapped[int]=mapped_column(primary_key=True)
    assessment_id: Mapped[int]=mapped_column(ForeignKey('assessments.id'))
    rule_id: Mapped[str]=mapped_column(String(80), index=True)
    title: Mapped[str]=mapped_column(String(200))
    category: Mapped[str]=mapped_column(String(100))
    severity: Mapped[str]=mapped_column(String(20))
    confidence: Mapped[str]=mapped_column(String(20))
    status: Mapped[str]=mapped_column(String(40), default='New')
    endpoint: Mapped[str]=mapped_column(String(700))
    description: Mapped[str]=mapped_column(Text)
    observation: Mapped[str]=mapped_column(Text)
    evidence: Mapped[str]=mapped_column(Text)
    remediation: Mapped[str]=mapped_column(Text)
    impact: Mapped[str]=mapped_column(Text)
    risk_score: Mapped[float]=mapped_column(Float, default=0)
    cvss_score: Mapped[float|None]=mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str|None]=mapped_column(String(512), nullable=True)
    cvss_source: Mapped[str|None]=mapped_column(String(300), nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)
    assessment: Mapped[Assessment]=relationship(back_populates='findings')

class Evidence(Base):
    __tablename__='evidence'
    id: Mapped[int]=mapped_column(primary_key=True)
    assessment_id: Mapped[int]=mapped_column(ForeignKey('assessments.id'))
    finding_id: Mapped[int|None]=mapped_column(ForeignKey('findings.id'), nullable=True)
    kind: Mapped[str]=mapped_column(String(50))
    content_redacted: Mapped[str]=mapped_column(Text)
    sha256: Mapped[str]=mapped_column(String(64))
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)

class AuditLog(Base):
    __tablename__='audit_logs'
    id: Mapped[int]=mapped_column(primary_key=True)
    username: Mapped[str]=mapped_column(String(80))
    action: Mapped[str]=mapped_column(String(120))
    detail: Mapped[str]=mapped_column(Text, default='')
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)

class AnalystNote(Base):
    __tablename__='analyst_notes'
    id: Mapped[int]=mapped_column(primary_key=True)
    finding_id: Mapped[int]=mapped_column(ForeignKey('findings.id', ondelete='CASCADE'), index=True)
    author: Mapped[str]=mapped_column(String(80))
    body: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)

class RetestRecord(Base):
    __tablename__='retest_records'
    id: Mapped[int]=mapped_column(primary_key=True)
    finding_id: Mapped[int]=mapped_column(ForeignKey('findings.id', ondelete='CASCADE'), index=True)
    tester: Mapped[str]=mapped_column(String(80))
    outcome: Mapped[str]=mapped_column(String(30))
    notes: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)

class FrameworkMapping(Base):
    __tablename__='framework_mappings'
    id: Mapped[int]=mapped_column(primary_key=True)
    finding_id: Mapped[int]=mapped_column(ForeignKey('findings.id', ondelete='CASCADE'), index=True)
    framework: Mapped[str]=mapped_column(String(40))
    reference: Mapped[str]=mapped_column(String(120))
    explanation: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)


class RecoveryCode(Base):
    __tablename__='recovery_codes'
    id: Mapped[int]=mapped_column(primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey('users.id', ondelete='CASCADE'), index=True)
    code_hash: Mapped[str]=mapped_column(String(64), unique=True)
    used_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)

class ApiKey(Base):
    __tablename__='api_keys'
    id: Mapped[int]=mapped_column(primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey('users.id', ondelete='CASCADE'), index=True)
    name: Mapped[str]=mapped_column(String(80))
    prefix: Mapped[str]=mapped_column(String(16), index=True)
    key_hash: Mapped[str]=mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True), default=now)
    last_used_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True), nullable=True)

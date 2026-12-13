"""Domain models for parsed Dockerfile instructions and lint findings."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Finding severity ranking."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ParsedInstruction(BaseModel):
    """Single logical Dockerfile instruction with line span and build stage index."""

    line: int
    stage: int
    keyword: str
    arguments: str


class LintFinding(BaseModel):
    """Actionable security or layer optimization finding."""

    rule_id: str
    severity: Severity
    line: int
    message: str
    suggestion: str


class LintReport(BaseModel):
    """Full audit report for a Dockerfile."""

    target: str
    stages: int
    security_score: float = Field(ge=0.0, le=100.0)
    passed: bool
    findings: list[LintFinding] = Field(default_factory=list)

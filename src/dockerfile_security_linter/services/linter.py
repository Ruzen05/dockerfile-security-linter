"""Dockerfile parser and security/layer-bloat rule engine."""

from __future__ import annotations

import re

from dockerfile_security_linter.models import (
    LintFinding,
    LintReport,
    ParsedInstruction,
    Severity,
)

SENSITIVE_KEY_RE = re.compile(
    r"(?i)\b(?:password|passwd|secret|api_key|token|private_key|aws_secret)\b\s*=\s*\S+"
)

RULE_CATALOG: dict[str, str] = {
    "DL_UNPINNED_BASE": "Base image uses :latest or lacks an explicit version tag.",
    "DL_ROOT_USER": "Final image stage runs as root without a non-root USER instruction.",
    "DL_EXPOSED_SECRET": "Sensitive credentials or .env file embedded into image layers.",
    "DL_BLOATED_LAYER": "Package cache not cleaned or pip/apt caches bloat image size.",
    "DL_ADD_USAGE": "Uses ADD instead of COPY for non-archive local files.",
    "DL_HEALTHCHECK_MISSING": "No HEALTHCHECK directive defined in the final runtime stage.",
}


def parse_dockerfile(content: str) -> list[ParsedInstruction]:
    """Parse raw Dockerfile text handling `#` comments and backslash continuations."""
    raw_lines = content.splitlines()
    instructions: list[ParsedInstruction] = []
    stage = 0
    buf: list[str] = []
    start_line = 0

    for idx, raw in enumerate(raw_lines, start=1):
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if not buf:
            start_line = idx
        if stripped.startswith("#") and buf:
            continue
        if stripped.endswith("\\"):
            buf.append(stripped[:-1].rstrip())
            continue
        buf.append(stripped)
        joined = " ".join(part for part in buf if part).strip()
        buf = []
        if not joined:
            continue
        parts = joined.split(None, 1)
        kw = parts[0].upper()
        args = parts[1].strip() if len(parts) > 1 else ""
        if kw == "FROM":
            stage += 1
        instructions.append(
            ParsedInstruction(line=start_line, stage=max(1, stage), keyword=kw, arguments=args)
        )
    return instructions


def _check_base_image(inst: ParsedInstruction) -> LintFinding | None:
    image_ref = inst.arguments.split()[0]
    if image_ref.lower() == "scratch":
        return None
    if "@sha256:" in image_ref:
        return None
    if ":" not in image_ref or image_ref.lower().endswith(":latest"):
        base_name = image_ref.split(":")[0]
        return LintFinding(
            rule_id="DL_UNPINNED_BASE",
            severity=Severity.HIGH,
            line=inst.line,
            message=f"Base image '{image_ref}' is unpinned or uses ':latest'.",
            suggestion=f"Pin an explicit slim release, e.g. `FROM {base_name}:3.12-slim`.",
        )
    return None


def lint_dockerfile_text(content: str, target: str = "Dockerfile") -> LintReport:
    """Audit Dockerfile contents and compute score + actionable fix suggestions."""
    instructions = parse_dockerfile(content)
    findings: list[LintFinding] = []
    final_stage = max((i.stage for i in instructions), default=1)
    has_non_root_user = False
    has_healthcheck = False
    run_count_final = 0

    for inst in instructions:
        if inst.keyword == "FROM":
            f = _check_base_image(inst)
            if f:
                findings.append(f)

        elif inst.keyword in ("ENV", "ARG"):
            if SENSITIVE_KEY_RE.search(inst.arguments):
                findings.append(
                    LintFinding(
                        rule_id="DL_EXPOSED_SECRET",
                        severity=Severity.CRITICAL,
                        line=inst.line,
                        message=(
                            f"{inst.keyword} hardcodes a sensitive key/secret in image metadata."
                        ),
                        suggestion=(
                            "Remove secrets from ENV/ARG; pass at runtime via `-e` or use "
                            "`RUN --mount=type=secret` during build."
                        ),
                    )
                )

        elif inst.keyword == "COPY":
            if re.search(r"(?:^|\s)\.env\b", inst.arguments):
                findings.append(
                    LintFinding(
                        rule_id="DL_EXPOSED_SECRET",
                        severity=Severity.CRITICAL,
                        line=inst.line,
                        message="Copies `.env` directly into the container filesystem.",
                        suggestion="Add `.env` to `.dockerignore` and inject secrets at runtime.",
                    )
                )

        elif inst.keyword == "ADD":
            if not re.search(r"\.(?:tar|tar\.gz|tgz|tar\.xz|bz2)\b", inst.arguments, re.IGNORECASE):
                findings.append(
                    LintFinding(
                        rule_id="DL_ADD_USAGE",
                        severity=Severity.MEDIUM,
                        line=inst.line,
                        message="`ADD` can unpack remote/unexpected sources; prefer `COPY`.",
                        suggestion=f"Replace with `COPY {inst.arguments}`.",
                    )
                )

        elif inst.keyword == "RUN":
            if inst.stage == final_stage:
                run_count_final += 1
            cmd = inst.arguments
            if ("apt-get install" in cmd) and ("/var/lib/apt/lists" not in cmd):
                findings.append(
                    LintFinding(
                        rule_id="DL_BLOATED_LAYER",
                        severity=Severity.MEDIUM,
                        line=inst.line,
                        message="`apt-get install` leaves package index cache in image layer.",
                        suggestion=(
                            "Add `--no-install-recommends` and clean up with "
                            "`&& rm -rf /var/lib/apt/lists/*` in the same RUN step."
                        ),
                    )
                )
            elif ("pip install" in cmd) and ("--no-cache-dir" not in cmd):
                findings.append(
                    LintFinding(
                        rule_id="DL_BLOATED_LAYER",
                        severity=Severity.MEDIUM,
                        line=inst.line,
                        message="`pip install` caches downloaded wheels in the layer.",
                        suggestion="Use `pip install --no-cache-dir ...` to shrink image size.",
                    )
                )

        elif inst.keyword == "USER" and inst.stage == final_stage:
            usr = inst.arguments.strip().lower()
            has_non_root_user = usr not in ("root", "0", "0:0")

        elif inst.keyword == "HEALTHCHECK" and inst.stage == final_stage:
            has_healthcheck = True

    if instructions and not has_non_root_user:
        findings.append(
            LintFinding(
                rule_id="DL_ROOT_USER",
                severity=Severity.HIGH,
                line=instructions[-1].line,
                message="Final container stage runs as root user.",
                suggestion=(
                    "Create and switch to a non-root user before CMD: "
                    "`RUN adduser --disabled-password --gecos '' appuser && USER appuser`."
                ),
            )
        )

    if run_count_final >= 4:
        findings.append(
            LintFinding(
                rule_id="DL_BLOATED_LAYER",
                severity=Severity.LOW,
                line=instructions[-1].line,
                message=f"Final stage has {run_count_final} separate RUN layers.",
                suggestion="Combine related RUN commands with `&&` or use a multi-stage build.",
            )
        )

    if instructions and not has_healthcheck:
        findings.append(
            LintFinding(
                rule_id="DL_HEALTHCHECK_MISSING",
                severity=Severity.LOW,
                line=instructions[-1].line,
                message="No HEALTHCHECK directive found in final stage.",
                suggestion="Add `HEALTHCHECK CMD curl -f http://localhost:8000/health || exit 1`.",
            )
        )

    penalties = {
        Severity.CRITICAL: 30.0,
        Severity.HIGH: 20.0,
        Severity.MEDIUM: 10.0,
        Severity.LOW: 5.0,
    }
    score = max(0.0, 100.0 - sum(penalties[f.severity] for f in findings))
    has_blocking = any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings)
    return LintReport(
        target=target,
        stages=final_stage,
        security_score=round(score, 1),
        passed=not has_blocking,
        findings=sorted(findings, key=lambda x: x.line),
    )

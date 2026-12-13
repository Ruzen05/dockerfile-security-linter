"""FastAPI lint API for inspecting Dockerfile text snippets."""

from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel

from dockerfile_security_linter.models import LintReport
from dockerfile_security_linter.services.linter import RULE_CATALOG, lint_dockerfile_text


class DockerfilePayload(BaseModel):
    """Request body containing Dockerfile text to audit."""

    filename: str = "Dockerfile"
    content: str


def create_app() -> FastAPI:
    """Create the FastAPI Dockerfile linter app."""
    app = FastAPI(title="Dockerfile Security Linter", version="0.1.0")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/rules")
    def api_rules() -> dict[str, str]:
        return RULE_CATALOG

    @app.post("/api/lint", response_model=LintReport)
    def api_lint(payload: DockerfilePayload) -> LintReport:
        return lint_dockerfile_text(payload.content, target=payload.filename)

    return app

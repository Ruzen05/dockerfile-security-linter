"""Tests for Dockerfile parsing, security & bloat rules, remediation tips, CLI, and API."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from dockerfile_security_linter.cli import app as cli_app
from dockerfile_security_linter.services.linter import lint_dockerfile_text
from dockerfile_security_linter.web import create_app


def test_flags_insecure_dockerfile_and_suggests_fixes() -> None:
    bad_df = """
FROM python:latest
ARG API_KEY=super_secret_placeholder
COPY .env /app/.env
RUN apt-get update && apt-get install -y curl
RUN pip install fastapi
ADD app.py /app/
"""
    report = lint_dockerfile_text(bad_df)
    rules = {f.rule_id for f in report.findings}
    assert "DL_UNPINNED_BASE" in rules
    assert "DL_EXPOSED_SECRET" in rules
    assert "DL_BLOATED_LAYER" in rules
    assert "DL_ADD_USAGE" in rules
    assert "DL_ROOT_USER" in rules
    assert report.passed is False
    assert all(f.suggestion for f in report.findings)


def test_hardened_dockerfile_passes_with_cli_and_api(tmp_path: Path) -> None:
    good_df = """
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml /app/
RUN pip install --no-cache-dir . \\
    && adduser --disabled-password --gecos "" appuser
USER appuser
HEALTHCHECK CMD python -c "import sys; sys.exit(0)"
CMD ["python", "-V"]
"""
    df_file = tmp_path / "Dockerfile"
    df_file.write_text(good_df, encoding="utf-8")

    runner = CliRunner()
    res = runner.invoke(cli_app, ["lint", str(df_file)])
    assert res.exit_code == 0, res.output

    client = TestClient(create_app())
    assert client.get("/health").json() == {"status": "ok"}
    api_res = client.post("/api/lint", json={"filename": "Dockerfile", "content": good_df})
    assert api_res.status_code == 200
    assert api_res.json()["passed"] is True
    assert api_res.json()["security_score"] == 100.0

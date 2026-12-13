"""Typer CLI (`docker-lint`) for auditing Dockerfiles."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from dockerfile_security_linter.services.linter import RULE_CATALOG, lint_dockerfile_text
from dockerfile_security_linter.web import create_app

app = typer.Typer(help="Audit Dockerfiles for root users, unpinned bases, secrets, and bloat.")
console = Console()


@app.command("rules")
def rules_cmd() -> None:
    """List built-in Dockerfile security and efficiency rules."""
    for rid, desc in RULE_CATALOG.items():
        console.print(f" - [cyan]{rid}[/cyan]: {desc}")


@app.command("lint")
def lint_cmd(
    dockerfile: Annotated[Path, typer.Argument(help="Path to Dockerfile.")] = Path("Dockerfile"),
    strict: Annotated[
        bool, typer.Option(help="Exit non-zero when high/critical issues are found.")
    ] = True,
) -> None:
    """Scan a Dockerfile and print findings with remediation suggestions."""
    if not dockerfile.exists():
        console.print(f"[red]File not found:[/red] {dockerfile}")
        raise typer.Exit(code=1)

    report = lint_dockerfile_text(dockerfile.read_text(encoding="utf-8"), target=str(dockerfile))
    table = Table(title=f"Dockerfile Audit: {dockerfile.name} — Score {report.security_score}/100")
    table.add_column("Line", justify="right")
    table.add_column("Severity")
    table.add_column("Rule")
    table.add_column("Issue")
    table.add_column("Suggested Fix")
    for f in report.findings:
        table.add_row(str(f.line), f.severity.value.upper(), f.rule_id, f.message, f.suggestion)
    console.print(table)

    if strict and not report.passed:
        raise typer.Exit(code=1)


@app.command("serve")
def serve_cmd(
    host: Annotated[str, typer.Option(help="Bind host.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Bind port.")] = 8000,
) -> None:
    """Launch the FastAPI Dockerfile audit service."""
    uvicorn.run(create_app(), host=host, port=port)

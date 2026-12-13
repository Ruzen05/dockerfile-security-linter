# Dockerfile Security Linter

[![CI](https://github.com/Ruzen05/dockerfile-security-linter/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/dockerfile-security-linter/actions/workflows/ci.yml)

Statically audits Dockerfiles across build stages for running as `root`, unpinned `:latest` or tagless base images, hardcoded secrets in `ENV`/`ARG` or `COPY .env`, uncleaned `apt-get`/`pip` cache bloat, and `ADD` usage — providing copy-pasteable remediation fixes for every finding.

## Architecture

```mermaid
flowchart LR
    DF[Dockerfile Source] --> Parser[Continuation-Aware Instruction Parser]
    Parser --> Rules[Security & Layer Bloat Rules]
    Rules --> Fix[Remediation Fix Generator + Score]
    Fix --> Out[Rich CLI / CI Gate / FastAPI]
```

## Quickstart

```bash
uv sync --dev
uv run docker-lint lint Dockerfile
uv run docker-lint rules
```

## Development

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```

## License

MIT

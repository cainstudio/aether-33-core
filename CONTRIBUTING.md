# Contributing to AETHER-33 Core

## Scope

This repository contains the open-source AETHER-33 core: local engine, SDK, CLI, API, verifier, docs, and tests.

Do not contribute proprietary CAIN infrastructure, secrets, customer data, or code you are not authorized to license under Apache-2.0.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
PYTHONPATH=src pytest -v
```

## Pull requests

- Keep changes focused.
- Add or update tests for behavior changes.
- Do not weaken tenant isolation, quarantine, authority boundaries, or verification checks without explicit security review.
- Preserve the export schema compatibility (`cain42.aether33.export.v1`) unless a versioned migration is included.
- Never commit secrets, private keys, or real tenant data.

## Security issues

Report vulnerabilities privately per [SECURITY.md](SECURITY.md). Do not open public issues for exploitable vulnerabilities.

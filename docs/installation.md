# Installation

## Prerequisites

- Python 3.10+ (tested with Python 3.14 in this workspace)
- pip

## Local install

```bash
git clone https://github.com/cainstudio/aether-33-core.git
cd aether-33-core
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Minimal runtime install

```bash
pip install -e .
```

## API server install

```bash
pip install -e ".[api]"
AETHER33_DB_PATH=./aether33.db AETHER33_REVIEWER_SECRET=change-me aether33 serve --host 127.0.0.1 --port 8333
```

## Docker

```bash
docker compose up --build
```

## Verify installation

```bash
PYTHONPATH=src pytest -v
python3 verifiers/aether33_export_verify.py --help
aether33 --help
```

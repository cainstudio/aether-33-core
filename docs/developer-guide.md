# Developer Guide

## Local workflow

```bash
pip install -e ".[dev]"
PYTHONPATH=src pytest -v
```

## CLI

```bash
aether33 --db ./aether33.db init
aether33 --db ./aether33.db write --tenant t1 --text "memory text" --tag demo
aether33 --db ./aether33.db search --tenant t1 --query "memory"
aether33 --db ./aether33.db get --tenant t1 <memory_id>
aether33 --db ./aether33.db forget --tenant t1 <memory_id>
aether33 --db ./aether33.db export --tenant t1 --out export.json
aether33 --db ./aether33.db verify export.json --pinned-pub <PUBKEY_B64>
```

## Python SDK

```python
from aether33 import Aether33Engine, Aether33Config
eng = Aether33Engine(Aether33Config(db_path="aether33.db", reviewer_secret="secret"))
```

## Export verification (standalone)

Use `verifiers/aether33_export_verify.py`. It does not import `aether33`.

## Config (env)

- `AETHER33_DB_PATH`
- `AETHER33_SIGNING_KEY_PATH`
- `AETHER33_SIGNING_KEY_SEED_HEX` (use carefully; prefer file)
- `AETHER33_REVIEWER_SECRET`
- `AETHER33_DEFAULT_SPACE`
- `AETHER33_MAX_TEXT_BYTES`

## Extending safely

- Keep `grants_authority=false` invariant everywhere.
- Do not expose quarantined text in default search/export.
- Do not make release possible without reviewer secret.
- Preserve tenant scoping in every new method/endpoint.
- Add tests for any new public behavior.

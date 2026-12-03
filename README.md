# py-kms-client

Shared Python library for DareAISearch services to encrypt and decrypt client and personal data with keys from
[kms-service](https://github.com/DareAISearch/kms-service). It uses the same stored format as
[ts-kms-client](https://github.com/DareAISearch/ts-kms-client), so data is readable across languages.

**Status:** not built yet. Design: [docs/DESIGN.md](docs/DESIGN.md).

## Develop

```sh
python -m venv .venv
.venv/Scripts/pip install -e ".[dev]"     # on Linux/macOS: .venv/bin/pip
ruff check . && ruff format --check . && mypy && pytest
```

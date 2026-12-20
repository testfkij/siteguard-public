# Contributing

Contributions are welcome. Keep the project small, dependency-light and safe by
default.

```sh
python -m pip install -e ".[dev]"
python -m pytest -q
```

- Add a test for every behaviour change.
- Do not add network calls at import time or on normal page requests.
- Preserve the strict CSP and the ZIP import checks.
- Update `README.md` when configuration or CLI behaviour changes.

Open an issue first for large changes so the scope can be agreed.

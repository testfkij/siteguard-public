# Contributing

Contributions are welcome. Keep the project small, dependency-light and safe by
default.

```sh
python -m pip install -e ".[dev]"
python -m pytest -q
python -m siteguard doctor
```

- Add a test for every behaviour change (unit tests for helpers, test-client
  tests for HTTP routes).
- Run `python -m siteguard doctor` after config or deployment changes.
- Do not add network calls at import time or on normal page requests.
- Preserve the strict CSP, the ZIP import checks and constant-time admin auth.
- Update `README.md`, `SETUP.md`, `SECURITY.md` and `CHANGELOG.md` when
  configuration or CLI behaviour changes.

Open an issue first for large changes so the scope can be agreed. For security
issues, follow the private reporting instructions in [SECURITY.md](SECURITY.md).

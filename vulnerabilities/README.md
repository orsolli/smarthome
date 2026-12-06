# Vulnerability scanner

Scans a Nix system with vulnix, records every finding in SQLite, and serves a
dependency tree with a timeline bar per package.

## Running it

```bash
python -m app scan --target /run/current-system
python -m app serve --bind 127.0.0.1:8001
```

On a host the scanner is configured through `default.nix`, which defines the
`services.smarthome.vulnerabilities` module: `databasePath`, `bindAddress`,
`federationOrigins`.

## Tests

```bash
nix-shell -p python3 python3Packages.bottle python3Packages.pytest \
  --command "cd vulnerabilities && python -m pytest tests -q -W ignore::DeprecationWarning"
```

Fixtures stay literal inside each test on purpose: there is no shared fixture
factory, so every test can be read on its own.

## Constraints worth knowing before changing code

- The hosts run **Bottle 0.13**. There is no `app.before` / `app.after`; hooks
  are `app.add_hook(name, func)` and an `after_request` hook is called with a
  single argument. The JSON plugin auto-serializes only dicts, so every JSON
  endpoint returns `json.dumps(...)` through `_json_response`, which is also the
  only place the CORS header is set.
- `Access-Control-Allow-Origin` is matched **exactly**: scheme, host and port
  must appear as the browser sends them, so `http://localhost:8001` and
  `http://127.0.0.1:8001` are two different origins.
- vulnix is called with `-C`, the runtime closure of the target, not the default
  build-time requisites. The reason is in the comment above the call in
  `core/real_scanner.py`.
- The web layer never opens the database for writing: `core.database.open_read_only`
  uses `file:<path>?mode=ro`, so "the UI only reads" is enforced by the driver.
- Scan output is never committed. `*.db` and `*.sqlite` are gitignored, and test
  fixtures use fake store hashes, `example` hostnames and `9.99.x` versions: this
  repository holds code, not findings about a particular machine.

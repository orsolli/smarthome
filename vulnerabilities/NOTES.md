# Implementation notes

Things learned while building the scanner that are not obvious from the code.
Operational recipes (the NVD cache, hosts built on another machine) live in TODO.md.

## Bottle 0.13 (what the hosts actually run)

- `Bottle` has **no `app.before` / `app.after` attributes**. Hooks are
  `app.add_hook(name, func)` with the names `before_request`, `after_request`,
  `app_reset`, `config`. Registering `@app.after` raises
  `AttributeError: 'Bottle' object has no attribute 'after'` at import time, which
  takes down every test that imports `app.app`.
- An `after_request` hook is called with **one argument**, not `(request, response)`,
  so a two-argument callback fails with a 500. Set response headers in the handler
  itself instead of in a hook.
- The JSON plugin auto-serializes only dict return values; lists must be serialized
  explicitly (`_json_response`). Because of that, the CORS header is added in
  `_json_response`, which every JSON endpoint now goes through (including `/health`
  and `/aggregation/...`).
- `Access-Control-Allow-Origin` is matched **exactly**: `http://localhost:8001` and
  `http://127.0.0.1:8001` are different origins even though they are the same machine,
  and a scheme or port difference matters too. `FEDERATION_ORIGINS` therefore has to
  spell out every way a peer page can be reached, and the fetch is two-way: the peer
  being read must allow the origin of the page doing the reading.

## The web layer and the database

- `core.database.init_db()` opens read-write and runs `CREATE TABLE` / `ALTER TABLE`
  on every call, so every web endpoint could write. Federation is only safe if
  "read-only" is enforced by the driver: `core.database.open_read_only()` opens
  `file:<path>?mode=ro` via `Path.as_uri()`, and a write then raises
  `sqlite3.OperationalError: attempt to write a readonly database`.
- A host that has never scanned has no `.db` file. `open_read_only` falls back to an
  in-memory schema so `/api/targets` returns `[]` instead of failing, and no file is
  created on disk. Schema migration (`_migrate`) stays the scan service's job, and
  `main()` no longer initializes the database at server startup.

## Federation design (Phase 8)

- Peers are typed into the page and kept in `localStorage` (`vuln-peers`,
  `vuln-peers-open`). No Nix config, no rebuild to add a machine.
- **The browser fetches the peer, not the aggregator process**, so nothing about a
  peer's storage ever reaches another machine. Consequence: peers must answer a
  cross-origin request, hence `Access-Control-Allow-Origin` gated by the
  `FEDERATION_ORIGINS` environment variable (module option
  `services.smarthome.vulnerabilities.federationOrigins`).
- **No port is hard-coded.** A peer typed as `peer-one` is read on the port this page
  itself came from; `peer-one:9000` keeps its own port. `location.host` labels the
  local accordion, so the server never needs `socket.gethostname()`.
- Each host keeps its own database; only the target summary crosses:
  `target, scan_count, first_scan, last_scan, latest_scan_id, worst_severity`.
  A tree view is a link to the host that owns the data (`http://<peer>/scan/<id>`),
  so remote bars are never rendered locally.
- Reachability has to be visible: a peer that cannot be fetched renders "Unreachable"
  rather than an empty accordion.

## Nix module gotchas

- `nix.extraOptions` is a single string: a second module setting it (buildserver,
  autoupgrade) silently overwrites the first. Use
  `nix.settings.experimental-features = [ "nix-command" "flakes" ];`.
- `networking.firewall.allowedTCPPorts` has no per-source form; restricting a port to a
  subnet needs `networking.firewall.extraCommands` (iptables) or `extraRules` (nftables).
- Plain string options conflict when two modules set them — `extraCommands` is not a
  list, so a host that already defines it cannot also inherit one from a shared module.

## Test suite

Run:

```bash
nix-shell -p python3 python3Packages.bottle python3Packages.pytest \
  --command "cd vulnerabilities && python -m pytest tests -q -W ignore::DeprecationWarning"
```

Fixtures stay literal and per-test on purpose: no shared fixture factory, so each
test can be read on its own.

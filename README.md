# Redis Config Security Auditor

Offline security audit of a `redis.conf` file **you own**. Paste it, upload
it, or point the CLI at it — the tool reads the text locally and reports
risky settings with a score, an explanation, redacted evidence (with line
numbers), and a concrete fix for every finding.

> ⚠️ **Offline only.** This tool never connects to Redis or to any network,
> never runs `redis-server`/`redis-cli`, and needs no credentials. Only
> audit configuration you own or have written permission to test. Secret
> values (`requirepass`, `masterauth`, ACL passwords/hashes) are redacted
> from all evidence, and your raw config is never stored — only a summary
> and the findings are kept in the local SQLite history.

## Why

Exposed, unauthenticated Redis is one of the most common cloud breaches:
instances bound to `0.0.0.0` with `protected-mode no` and no password get
scanned and hijacked within hours. This auditor checks the settings that
matter before that happens.

## What it checks

- **Network exposure** — missing `bind`, `bind 0.0.0.0`/`::`, public IP
  binds, `protected-mode no`, default port 6379, `port 0` with no listener.
- **Authentication** — no `requirepass`/ACL password at all, weak/short/
  digits-only/repeated-character passwords.
- **ACL users** — `nopass`, `allcommands`, `~*`/`allkeys`,
  `+@dangerous`/`+@admin`, unrestricted default user, short or plain-text
  ACL passwords (use `#<sha256>` hashes), users with no password rule,
  `aclfile` combined with inline `user` lines.
- **Dangerous commands** — `FLUSHALL`, `FLUSHDB`, `CONFIG`, `DEBUG`,
  `SHUTDOWN`, `EVAL`, `KEYS`, `MIGRATE`, `MODULE`, `ACL`, `CLUSTER`,
  `SAVE`/`BGSAVE`, `REPLICAOF`, `SWAPDB`, `FUNCTION`, `SCRIPT` not
  renamed/disabled, guessable renames, and the
  `enable-debug-command` / `enable-module-command` /
  `enable-protected-configs` switches.
- **TLS** — no `tls-port`, missing cert/key/CA, `tls-auth-clients no`,
  old `tls-protocols` (TLSv1/1.1), weak ciphers, `tls-replication` /
  `tls-cluster` off, server-cipher preference.
- **Memory** — missing/`0` `maxmemory`, `noeviction` policy, random
  eviction, tiny `maxmemory-samples`.
- **Persistence** — no AOF and no RDB, `appendfsync no`, RDB checksum/
  compression off, `stop-writes-on-bgsave-error no`, data `dir` in a web
  root or `/tmp`, `dbfilename` path traversal / default `dump.rdb` in a
  web root.
- **Logging & process** — no `logfile`, log in web root/`/tmp`,
  `loglevel debug`/`verbose`, `supervised`/`daemonize`/`pidfile` issues.
- **Connections** — `timeout 0`, `tcp-keepalive 0`, extreme `maxclients`,
  low `tcp-backlog`.
- **Observability** — slow log disabled/everything/too short, latency
  monitor off, `notify-keyspace-events AKE`.
- **Replication & cluster** — replica without `masterauth`, weak
  `masterauth`, writable replica, cluster config file in `/tmp`/web root,
  `cluster-require-full-coverage no`, tiny `cluster-node-timeout`.
- **Modules, socket & misc** — `loadmodule` (especially from `/tmp`/web
  root), `unixsocketperm 777`/loose, socket in `/tmp`, unsafe `include`,
  `activerehashing no`, huge `io-threads`/encoding thresholds/`databases`,
  unlimited Pub/Sub output buffer, duplicate directives, unknown
  directives (typo catcher).

## Scoring

Start at 100. Each finding deducts by severity:
**critical −25, high −15, medium −8, low −3, info −0** (floor 0).
Grades: **A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40**.

Demo configs included: **good** (100/A, no findings), **mixed** (64/C),
**bad** (0/F, an exposed instance). Demo passwords are fake.

## Quick start

```bash
pip install -r requirements.txt
python app.py            # web UI on http://127.0.0.1:3131
```

Then paste/upload your `redis.conf`, or click a demo. Every audit is saved
to the local history (`redis_audits.db`, summaries only) and can be
downloaded as a Markdown report.

## CLI

```bash
python cli.py --list-demos
python cli.py --demo good
python cli.py --file /etc/redis/redis.conf --name "prod cache" --out report.md
python cli.py --list          # saved audits
python cli.py --demo bad --no-save
```

## Project layout

| File | Purpose |
|---|---|
| `checker.py` | Parser + all checks, scoring, secret redaction |
| `demo_data.py` | good / mixed / bad demo configs |
| `app.py` | Flask web UI (port **3131**) |
| `cli.py` | Command-line interface |
| `db.py` | SQLite history (summary + findings only, no raw config/secrets) |
| `report.py` | Markdown report export |
| `templates/`, `static/` | Web UI templates, CSS, signature |
| `tests/` | pytest suite |

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Notes & limits

- This is a tolerant line reader, not a full Redis parser; `include`d
  files are flagged so you audit them too.
- It checks configuration text only. It cannot see file permissions,
  firewall rules, or runtime `CONFIG SET` changes — check those too
  (e.g. `redis.conf` and TLS keys should be `600`, owned by the redis user).
- Renaming dangerous commands is defence-in-depth; ACLs with
  `-@dangerous` are the modern primary control. The auditor checks both.

## License

MIT — see [LICENSE](LICENSE).

BY: KADIM Mohamed

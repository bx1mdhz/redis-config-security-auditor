import io
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from checker import (SEVERITY_POINTS, audit_text, directives_named, grade_for,
                     last_value, parse_config, redact)
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown
import db as dbmod

ROOT = os.path.join(os.path.dirname(__file__), "..")


def audit(body):
    return audit_text(body, "test")


def ids(result):
    return {f["id"] for f in result["findings"]}


def sev(result, fid):
    return next(f["severity"] for f in result["findings"] if f["id"] == fid)


# --------------------------------------------------------------------- demos
def test_demo_good_scores_100():
    r = run_demo("good")
    assert r["score"] == 100 and r["grade"] == "A" and r["findings"] == []


def test_demo_mixed_is_in_the_middle():
    r = run_demo("mixed")
    assert r["score"] == 64 and r["grade"] == "C" and r["findings"]


def test_demo_bad_scores_zero():
    r = run_demo("bad")
    assert r["score"] == 0 and r["grade"] == "F"
    assert len(r["findings"]) >= 30
    assert r["counts"]["critical"] >= 3
    scores = [run_demo(k)["score"] for k in ("good", "mixed", "bad")]
    assert scores == sorted(scores, reverse=True)


def test_demo_unknown_returns_none():
    assert run_demo("nope") is None
    assert set(DEMO_CONFIGS) == {"good", "mixed", "bad"}


@pytest.mark.parametrize("score,grade", [
    (100, "A"), (90, "A"), (89, "B"), (75, "B"), (74, "C"), (60, "C"),
    (59, "D"), (40, "D"), (39, "F"), (0, "F")])
def test_grade_boundaries(score, grade):
    assert grade_for(score) == grade


def test_severity_points():
    assert SEVERITY_POINTS == {"critical": 25, "high": 15, "medium": 8,
                               "low": 3, "info": 0}


def test_score_matches_deductions():
    r = run_demo("mixed")
    assert r["score"] == 100 - sum(SEVERITY_POINTS[f["severity"]]
                                   for f in r["findings"])


def test_finding_shape():
    for f in run_demo("bad")["findings"]:
        assert set(f) == {"id", "severity", "title", "evidence", "why", "fix"}
        assert f["severity"] in SEVERITY_POINTS
        assert f["title"] and f["why"] and f["fix"]


def test_findings_sorted_by_severity():
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranks = [order[f["severity"]] for f in run_demo("bad")["findings"]]
    assert ranks == sorted(ranks)


@pytest.mark.parametrize("bad", ["", "   ", "\n\n", "# only a comment\n"])
def test_empty_config_rejected(bad):
    with pytest.raises(ValueError):
        audit_text(bad)


# -------------------------------------------------------------------- parser
def test_parser_skips_comments_and_blanks():
    ds = parse_config("# comment\n\nbind 127.0.0.1\nport 6380\n")
    assert [d["name"] for d in ds] == ["bind", "port"]
    assert ds[0]["line"] == 3


def test_parser_quoted_values():
    ds = parse_config('tls-protocols "TLSv1.2 TLSv1.3"\nrename-command FLUSHALL ""\n')
    assert ds[0]["args"] == ["TLSv1.2 TLSv1.3"]
    assert ds[1]["args"] == ["FLUSHALL", ""]


def test_parser_acl_hash_is_not_a_comment():
    ds = parse_config("user app on #abc123 ~app:* +@read\n")
    assert "#abc123" in ds[0]["args"]


def test_last_value_wins():
    ds = parse_config("port 6379\nport 6380\n")
    assert last_value(ds, "port") == "6380"
    assert len(directives_named(ds, "port")) == 2
    assert last_value(ds, "missing", "x") == "x"


def test_evidence_has_line_number():
    r = audit("bind 127.0.0.1\nprotected-mode no\n")
    f = next(f for f in r["findings"] if f["id"] == "protected-mode-off")
    assert f["evidence"].startswith("line 2:")


# ------------------------------------------------------------------ redaction
@pytest.mark.parametrize("raw,secret", [
    ("requirepass SuperSecretValue123", "SuperSecretValue123"),
    ("masterauth AnotherSecret456", "AnotherSecret456"),
    ("user app on >MyPlainPassword ~app:* +@read", "MyPlainPassword"),
    ("user app on #deadbeefhashvalue ~app:* +@read", "deadbeefhashvalue"),
    ("tls-key-file-pass KeyPassphrase789", "KeyPassphrase789"),
])
def test_redact_hides_secrets(raw, secret):
    assert secret not in redact(raw)
    assert "[REDACTED]" in redact(raw)


def test_secrets_never_in_findings_or_config():
    r = audit("bind 0.0.0.0\nrequirepass shortsecret\n"
              "user app on >plainsecretpw ~* allcommands\n")
    blob = str(r["findings"]) + str(r["config"])
    assert "shortsecret" not in blob
    assert "plainsecretpw" not in blob


# -------------------------------------------------------------- bind / network
@pytest.mark.parametrize("body,fid", [
    ("port 6380\n", "bind-missing"),
    ("bind 0.0.0.0\n", "bind-all-interfaces"),
    ("bind ::\n", "bind-all-interfaces"),
    ("bind 45.33.32.156\n", "bind-public-ip"),
    ("bind 127.0.0.1\nprotected-mode no\n", "protected-mode-off"),
    ("bind 127.0.0.1\n", "protected-mode-missing"),
    ("bind 127.0.0.1\nport 6379\n", "port-default"),
    ("bind 127.0.0.1\nport abc\n", "port-invalid"),
    ("bind 127.0.0.1\nport 0\n", "no-listener"),
])
def test_network_findings(body, fid):
    assert fid in ids(audit(body))


def test_loopback_bind_is_clean():
    r = audit("bind 127.0.0.1 -::1\nprotected-mode yes\nport 6380\n")
    assert "bind-all-interfaces" not in ids(r)
    assert "bind-public-ip" not in ids(r)
    assert "bind-missing" not in ids(r)


def test_protected_mode_off_critical_when_exposed():
    r = audit("bind 0.0.0.0\nprotected-mode no\n")
    assert sev(r, "protected-mode-off") == "critical"
    r2 = audit("bind 127.0.0.1\nprotected-mode no\n")
    assert sev(r2, "protected-mode-off") == "high"


# ------------------------------------------------------------------ auth / ACL
@pytest.mark.parametrize("body,fid", [
    ("bind 127.0.0.1\nport 6380\n", "no-authentication"),
    ("requirepass redis\n", "requirepass-weak"),
    ("requirepass 123456789012345678901234\n", "requirepass-weak"),
    ("requirepass Ab1!xY9z\n", "requirepass-weak"),
    ("requirepass Ab1!xY9zQw2@Er5&\n", "requirepass-weak"),
    ("aclfile /etc/redis/users.acl\nuser app on >LongPassword123456789 ~app:* +@read\n",
     "aclfile-and-user"),
    ("user app on nopass ~app:* +@read\n", "acl-nopass"),
    ("user app on >LongPassword123456789 ~app:* allcommands\n", "acl-allcommands"),
    ("user app on >LongPassword123456789 ~* +@read\n", "acl-allkeys"),
    ("user app on >LongPassword123456789 allkeys +@read\n", "acl-allkeys"),
    ("user app on >LongPassword123456789 ~app:* +@dangerous\n",
     "acl-dangerous-category"),
    ("user app on >LongPassword123456789 ~app:* +@admin\n",
     "acl-dangerous-category"),
    ("user app on >LongPassword123456789 ~app:* +@read\n",
     "acl-default-user-open"),
    ("user app on >short ~app:* +@read\n", "acl-weak-password"),
    ("user app on >LongPassword123456789 ~app:* +@read\n",
     "acl-plaintext-password"),
    ("user app on ~app:* +@read\n", "acl-user-no-password"),
])
def test_auth_acl_findings(body, fid):
    assert fid in ids(audit(body))


def test_no_auth_critical_when_exposed_high_when_loopback():
    assert sev(audit("bind 0.0.0.0\n"), "no-authentication") == "critical"
    assert sev(audit("bind 127.0.0.1\nprotected-mode yes\n"),
               "no-authentication") == "high"


def test_strong_requirepass_ok():
    r = audit("requirepass Xk9mQ2vLp7Zr4Nt8Ws3Yb6Hc1Jd5Fg\n")
    assert "requirepass-weak" not in ids(r)
    assert "no-authentication" not in ids(r)


def test_hashed_acl_user_with_default_off_ok():
    r = audit("user default off\n"
              "user app on #9f86d081884c7d659a2feaa0c55ad015 ~app:* +@read\n")
    for fid in ("acl-nopass", "acl-allcommands", "acl-allkeys",
                "acl-plaintext-password", "acl-default-user-open",
                "no-authentication"):
        assert fid not in ids(r)


# --------------------------------------------------------- dangerous commands
def test_dangerous_commands_missing_high_when_many():
    r = audit("bind 127.0.0.1\n")
    assert sev(r, "dangerous-commands-enabled") == "high"


def test_dangerous_commands_medium_when_few_left():
    body = "".join(f'rename-command {c} ""\n' for c in
                   ["FLUSHALL", "FLUSHDB", "CONFIG", "DEBUG", "SHUTDOWN",
                    "EVAL", "EVALSHA", "KEYS", "MIGRATE", "MODULE", "ACL",
                    "CLUSTER", "SAVE", "BGSAVE", "REPLICAOF"])
    assert sev(audit(body), "dangerous-commands-enabled") == "medium"


def test_all_dangerous_renamed_ok():
    from checker import DANGEROUS_COMMANDS
    body = "".join(f'rename-command {c} ""\n' for c in DANGEROUS_COMMANDS)
    assert "dangerous-commands-enabled" not in ids(audit(body))


@pytest.mark.parametrize("body,fid", [
    ('rename-command FLUSHALL "FLUSHALL2"\n', "rename-command-guessable"),
    ("enable-debug-command yes\n", "enable-debug-command"),
    ("enable-module-command yes\n", "enable-module-command"),
    ("enable-protected-configs yes\n", "enable-protected-configs"),
])
def test_dangerous_switches(body, fid):
    assert fid in ids(audit(body))


def test_dangerous_switches_off_ok():
    r = audit("enable-debug-command no\nenable-module-command no\n"
              "enable-protected-configs no\n")
    assert not ({"enable-debug-command", "enable-module-command",
                 "enable-protected-configs"} & ids(r))


# ------------------------------------------------------------------------ TLS
@pytest.mark.parametrize("body,fid,expected_sev", [
    ("bind 0.0.0.0\n", "tls-disabled", "high"),
    ("bind 192.168.1.10\n", "tls-disabled", "medium"),
    ("bind 127.0.0.1\n", "tls-disabled", "low"),
    ("tls-port 6380\n", "tls-cert-missing", "high"),
    ("tls-port 6380\ntls-cert-file /etc/redis.crt\n", "tls-key-missing", "high"),
    ("tls-port 6380\ntls-cert-file /etc/redis.crt\ntls-key-file /etc/redis.key\n",
     "tls-ca-missing", "medium"),
    ("tls-port 6380\ntls-auth-clients no\n", "tls-auth-clients-off", "medium"),
    ("tls-port 6380\n", "tls-auth-clients-missing", "low"),
    ('tls-port 6380\ntls-protocols "TLSv1.1 TLSv1.2"\n',
     "tls-old-protocols", "high"),
    ("tls-port 6380\n", "tls-protocols-missing", "low"),
    ("tls-port 6380\ntls-ciphers RC4-SHA:DES-CBC3-SHA\n",
     "tls-weak-ciphers", "high"),
    ("tls-port 6380\ntls-prefer-server-ciphers no\n",
     "tls-prefer-server-ciphers-off", "low"),
    ("tls-port 6380\nreplicaof 10.0.0.1 6379\nmasterauth LongPassword123456789\n",
     "tls-replication-off", "medium"),
    ("tls-port 6380\ncluster-enabled yes\n", "tls-cluster-off", "medium"),
])
def test_tls_findings(body, fid, expected_sev):
    r = audit(body)
    assert fid in ids(r) and sev(r, fid) == expected_sev


def test_tls_modern_protocols_ok():
    r = audit('tls-port 6380\ntls-protocols "TLSv1.2 TLSv1.3"\n'
              "tls-cert-file /etc/redis.crt\ntls-key-file /etc/redis.key\n"
              "tls-ca-cert-file /etc/ca.crt\ntls-auth-clients yes\n")
    assert not ({"tls-old-protocols", "tls-cert-missing", "tls-key-missing",
                 "tls-ca-missing", "tls-auth-clients-off"} & ids(r))


# --------------------------------------------------------- memory / persistence
@pytest.mark.parametrize("body,fid", [
    ("bind 127.0.0.1\n", "maxmemory-missing"),
    ("maxmemory 0\n", "maxmemory-missing"),
    ("maxmemory 1gb\n", "maxmemory-policy-noeviction"),
    ("maxmemory 1gb\nmaxmemory-policy noeviction\n",
     "maxmemory-policy-noeviction"),
    ("maxmemory 1gb\nmaxmemory-policy allkeys-random\n",
     "maxmemory-policy-random"),
    ("maxmemory 1gb\nmaxmemory-policy allkeys-lru\nmaxmemory-samples 1\n",
     "maxmemory-samples-low"),
    ('appendonly no\nsave ""\n', "persistence-disabled"),
    ("appendonly no\nsave 900 1\n", "appendonly-off"),
    ("appendonly yes\nappendfsync no\n", "appendfsync-no"),
    ("appendonly yes\naof-use-rdb-preamble no\n", "aof-rdb-preamble-off"),
    ("rdbchecksum no\n", "rdbchecksum-off"),
    ("rdbcompression no\n", "rdbcompression-off"),
    ("stop-writes-on-bgsave-error no\n", "stop-writes-on-bgsave-error-off"),
    ("bind 127.0.0.1\n", "dir-missing"),
    ("dir /var/www/html\n", "dir-web-root"),
    ("dir /tmp\n", "dir-tmp"),
    ("dir /\n", "dir-root"),
    ("dbfilename ../dump.rdb\n", "dbfilename-path"),
    ("dir /var/www/html\n", "dbfilename-default-webroot"),
])
def test_memory_persistence_findings(body, fid):
    assert fid in ids(audit(body))


def test_good_memory_persistence_ok():
    r = audit("maxmemory 2gb\nmaxmemory-policy allkeys-lfu\n"
              "appendonly yes\nappendfsync everysec\ndir /var/lib/redis\n")
    assert not ({"maxmemory-missing", "maxmemory-policy-noeviction",
                 "persistence-disabled", "appendonly-off", "dir-web-root"}
                & ids(r))


# ------------------------------------------------------------ logging/process
@pytest.mark.parametrize("body,fid", [
    ("bind 127.0.0.1\n", "logfile-missing"),
    ('logfile ""\n', "logfile-missing"),
    ("logfile /tmp/redis.log\n", "logfile-unsafe-path"),
    ("logfile /var/www/html/redis.log\n", "logfile-unsafe-path"),
    ("loglevel debug\n", "loglevel-debug"),
    ("loglevel verbose\n", "loglevel-verbose"),
    ("daemonize yes\nsupervised no\n", "supervised-off-daemonize"),
    ("daemonize yes\n", "pidfile-missing"),
    ("pidfile /tmp/redis.pid\n", "pidfile-tmp"),
    ("timeout 0\n", "timeout-zero"),
    ("tcp-keepalive 0\n", "tcp-keepalive-off"),
    ("maxclients 100000\n", "maxclients-huge"),
    ("maxclients 10\n", "maxclients-tiny"),
    ("tcp-backlog 16\n", "tcp-backlog-low"),
])
def test_logging_process_connection_findings(body, fid):
    assert fid in ids(audit(body))


# --------------------------------------------------------------- observability
@pytest.mark.parametrize("body,fid", [
    ("slowlog-log-slower-than -1\n", "slowlog-disabled"),
    ("slowlog-log-slower-than 0\n", "slowlog-everything"),
    ("slowlog-max-len 16\n", "slowlog-max-len-low"),
    ("latency-monitor-threshold 0\n", "latency-monitor-off"),
    ("bind 127.0.0.1\n", "latency-monitor-off"),
    ("notify-keyspace-events AKE\n", "notify-keyspace-events-all"),
])
def test_observability_findings(body, fid):
    assert fid in ids(audit(body))


# -------------------------------------------------------- replication / cluster
@pytest.mark.parametrize("body,fid", [
    ("replicaof 10.0.0.1 6379\n", "replica-no-masterauth"),
    ("replicaof 10.0.0.1 6379\nmasterauth redis\n", "masterauth-weak"),
    ("replicaof 10.0.0.1 6379\nmasterauth LongPassword123456789\n"
     "replica-read-only no\n", "replica-writable"),
    ("cluster-enabled yes\ncluster-config-file /tmp/nodes.conf\n",
     "cluster-config-unsafe-path"),
    ("cluster-enabled yes\ncluster-require-full-coverage no\n",
     "cluster-full-coverage-off"),
    ("cluster-enabled yes\ncluster-node-timeout 1000\n",
     "cluster-node-timeout-low"),
])
def test_replication_cluster_findings(body, fid):
    assert fid in ids(audit(body))


# ---------------------------------------------------------------- modules/misc
@pytest.mark.parametrize("body,fid", [
    ("loadmodule /usr/lib/redis/search.so\n", "loadmodule-present"),
    ("loadmodule /tmp/evil.so\n", "loadmodule-unsafe-path"),
    ("loadmodule /var/www/html/evil.so\n", "loadmodule-unsafe-path"),
    ("unixsocket /var/run/redis/redis.sock\n", "unixsocketperm-missing"),
    ("unixsocket /var/run/redis/redis.sock\nunixsocketperm 777\n",
     "unixsocketperm-777"),
    ("unixsocket /var/run/redis/redis.sock\nunixsocketperm 666\n",
     "unixsocketperm-loose"),
    ("unixsocket /tmp/redis.sock\nunixsocketperm 770\n", "unixsocket-tmp"),
    ("include /etc/redis/extra.conf\n", "include-present"),
    ("include /tmp/extra.conf\n", "include-unsafe-path"),
    ("activerehashing no\n", "activerehashing-off"),
    ("io-threads 64\n", "io-threads-huge"),
    ("hash-max-listpack-entries 8192\n", "encoding-thresholds-huge"),
    ("databases 4096\n", "databases-huge"),
    ("client-output-buffer-limit pubsub 0 0 0\n", "pubsub-buffer-unlimited"),
    ("port 6379\nport 6380\n", "duplicate-directives"),
    ("frobnicate yes\n", "unknown-directives"),
])
def test_module_socket_misc_findings(body, fid):
    assert fid in ids(audit(body))


def test_info_findings_cost_nothing():
    r = audit("include /etc/redis/extra.conf\nfrobnicate yes\n")
    info = [f for f in r["findings"] if f["severity"] == "info"]
    assert info and all(SEVERITY_POINTS[f["severity"]] == 0 for f in info)


def test_config_summary_has_no_secrets():
    r = audit("bind 127.0.0.1\nport 6380\nrequirepass Xk9mQ2vLp7Zr4Nt8Ws3Yb6Hc\n")
    assert r["config"]["requirepass_set"] is True
    assert r["config"]["bind"] == ["127.0.0.1"]
    assert r["config"]["port"] == 6380


# ------------------------------------------------------------------- db/report
def test_db_roundtrip_and_no_raw_config(tmp_path):
    path = str(tmp_path / "t.db")
    result = audit("bind 0.0.0.0\nrequirepass TopSecretValue999\n")
    with dbmod.init_db(path) as c:
        aid = dbmod.save_audit(c, result)
        listed = dbmod.list_audits(c)
        got = dbmod.get_audit(c, aid)
        assert dbmod.get_audit(c, 9999) is None
    assert listed[0]["id"] == aid
    assert got["score"] == result["score"]
    assert got["findings"] == result["findings"]
    assert b"TopSecretValue999" not in open(path, "rb").read()


def test_markdown_report():
    md = to_markdown(run_demo("bad"))
    assert "# Redis Config Security Audit" in md
    assert "Score:" in md and "0/100" in md
    assert "BY: KADIM Mohamed" in md
    assert "masterauth [REDACTED]" in md
    good = to_markdown(run_demo("good"))
    assert "No findings" in good


# ------------------------------------------------------------------------ Flask
@pytest.fixture()
def client(tmp_path):
    from app import create_app
    app = create_app(str(tmp_path / "web.db"))
    app.config["TESTING"] = True
    return app.test_client()


def test_flask_index(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Redis Config Security Auditor" in r.data
    assert b"KADIM Mohamed" in r.data


@pytest.mark.parametrize("demo", ["good", "mixed", "bad"])
def test_flask_demo_flow(client, demo):
    r = client.post("/audit", data={"demo": demo})
    assert r.status_code == 302
    page = client.get(r.headers["Location"])
    assert page.status_code == 200
    assert b"Score:" in page.data
    md = client.get(r.headers["Location"] + ".md")
    assert md.status_code == 200
    assert b"Redis Config Security Audit" in md.data


def test_flask_paste_and_upload(client):
    r = client.post("/audit", data={"name": "mine",
                                    "input": "bind 0.0.0.0\nprotected-mode no\n"})
    assert r.status_code == 302
    page = client.get(r.headers["Location"])
    assert b"mine" in page.data and b"protected-mode" in page.data
    up = client.post("/audit", data={
        "name": "uploaded",
        "file": (io.BytesIO(b"bind 127.0.0.1\nport 6380\n"), "redis.conf")},
        content_type="multipart/form-data")
    assert up.status_code == 302


def test_flask_errors(client):
    assert client.post("/audit", data={"demo": "nope"}).status_code == 404
    assert client.post("/audit", data={"input": "  "}).status_code == 400
    assert client.get("/audit/9999").status_code == 404
    assert client.get("/audit/9999.md").status_code == 404


def test_flask_history_listed(client):
    client.post("/audit", data={"demo": "good"})
    r = client.get("/")
    assert b"Demo: hardened Redis" in r.data


# -------------------------------------------------------------------------- CLI
def test_cli_demo_and_list_demos(capsys):
    import cli
    assert cli.main(["--list-demos"]) == 0
    assert capsys.readouterr().out.split() == ["bad", "good", "mixed"]
    assert cli.main(["--demo", "good", "--no-save"]) == 0
    out = capsys.readouterr().out
    assert "100/100" in out and "No findings" in out
    assert cli.main(["--demo", "bad", "--no-save"]) == 0
    assert "0/100" in capsys.readouterr().out


def test_cli_file_and_out(tmp_path, capsys):
    import cli
    conf = tmp_path / "redis.conf"
    conf.write_text("bind 0.0.0.0\nprotected-mode no\n")
    out_md = tmp_path / "report.md"
    assert cli.main(["--file", str(conf), "--no-save",
                     "--out", str(out_md)]) == 0
    assert "Report written" in capsys.readouterr().out
    assert "Redis Config Security Audit" in out_md.read_text()


def test_cli_no_args_and_list(tmp_path, capsys, monkeypatch):
    import cli
    monkeypatch.setattr(cli, "DB", str(tmp_path / "cli.db"))
    assert cli.main([]) == 2
    capsys.readouterr()
    assert cli.main(["--demo", "mixed"]) == 0
    assert "Saved as audit #1" in capsys.readouterr().out
    assert cli.main(["--list"]) == 0
    assert "#1" in capsys.readouterr().out


# ------------------------------------------------------------------ repo files
def test_project_files_exist():
    for rel in ("app.py", "checker.py", "cli.py", "db.py", "demo_data.py",
                "report.py", "README.md", "LICENSE", "requirements.txt",
                "requirements-dev.txt", "templates/index.html",
                "templates/report.html", "static/style.css",
                "static/signature.svg"):
        assert os.path.isfile(os.path.join(ROOT, rel)), rel


def test_requirements_and_license():
    assert open(os.path.join(ROOT, "requirements.txt")).read().strip() == "Flask>=3.0"
    assert open(os.path.join(ROOT, "requirements-dev.txt")).read().strip() == "pytest>=8.0"
    lic = open(os.path.join(ROOT, "LICENSE")).read()
    assert "MIT License" in lic and "KADIM Mohamed" in lic


def test_app_uses_port_3131():
    src = open(os.path.join(ROOT, "app.py")).read()
    assert "port=3131" in src

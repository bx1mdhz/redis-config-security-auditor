"""Offline Redis configuration security auditor.

Audits ``redis.conf`` text that you own (paste it, upload it, or point the
CLI at a file on your own server). It NEVER connects to Redis or to any
network, never runs ``redis-server``/``redis-cli`` and needs no credentials:
analysis is purely local, on the text you provide, using only the Python
standard library (a tolerant line reader, not a full Redis parser).

Secret values (``requirepass``, ``masterauth``, ACL passwords/hashes) are
redacted from every finding's evidence, and the raw config is never stored
by this tool -- only a summary and the findings.
"""
import ipaddress
import re
import shlex

SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

WEAK_PASSWORDS = {
    "redis", "password", "passw0rd", "123456", "12345678", "123456789",
    "1234567890", "qwerty", "letmein", "admin", "administrator", "root",
    "changeme", "default", "secret", "test", "demo", "welcome", "master",
    "slave", "replica", "cluster", "foobared", "p@ssw0rd", "abc123",
    "iloveyou", "monkey", "dragon", "football", "sunshine", "princess",
}
# Commands that should be renamed away / disabled (or blocked via ACLs).
DANGEROUS_COMMANDS = [
    "FLUSHALL", "FLUSHDB", "CONFIG", "DEBUG", "SHUTDOWN", "EVAL", "EVALSHA",
    "KEYS", "MIGRATE", "MODULE", "ACL", "CLUSTER", "SAVE", "BGSAVE",
    "REPLICAOF", "SLAVEOF", "SWAPDB", "FUNCTION", "SCRIPT",
]
WEB_ROOT_HINTS = ("/var/www", "public_html", "htdocs", "/usr/share/nginx/html",
                  "/srv/www", "/home/www", "wwwroot")
KNOWN_DIRECTIVES = {
    "bind", "protected-mode", "port", "tls-port", "tcp-backlog", "unixsocket",
    "unixsocketperm", "timeout", "tcp-keepalive", "daemonize", "supervised",
    "pidfile", "loglevel", "logfile", "syslog-enabled", "syslog-ident",
    "syslog-facility", "databases", "always-show-logo", "set-proc-title",
    "proc-title-template", "save", "stop-writes-on-bgsave-error",
    "rdbcompression", "rdbchecksum", "dbfilename", "rdb-del-sync-files",
    "dir", "replicaof", "slaveof", "masterauth", "masteruser",
    "replica-serve-stale-data", "replica-read-only", "repl-diskless-sync",
    "repl-diskless-sync-delay", "repl-diskless-load", "repl-ping-replica-period",
    "repl-timeout", "repl-disable-tcp-nodelay", "repl-backlog-size",
    "repl-backlog-ttl", "replica-priority", "slave-priority",
    "min-replicas-to-write", "min-slaves-to-write", "min-replicas-max-lag",
    "min-slaves-max-lag", "replica-announce-ip", "replica-announce-port",
    "requirepass", "maxclients", "maxmemory", "maxmemory-policy",
    "maxmemory-samples", "maxmemory-eviction-tenacity", "lazyfree-lazy-eviction",
    "lazyfree-lazy-expire", "lazyfree-lazy-server-del", "lazyfree-lazy-user-del",
    "lazyfree-lazy-user-flush", "lazyfree-lazy-flush", "appendonly",
    "appendfilename", "appenddirname", "appendfsync", "no-appendfsync-on-rewrite",
    "auto-aof-rewrite-percentage", "auto-aof-rewrite-min-size",
    "aof-load-truncated", "aof-use-rdb-preamble", "aof-timestamp-enabled",
    "lua-time-limit", "cluster-enabled", "cluster-config-file",
    "cluster-node-timeout", "cluster-replica-validity-factor",
    "cluster-migration-barrier", "cluster-require-full-coverage",
    "cluster-replica-no-failover", "cluster-allow-reads-when-down",
    "cluster-allow-pubsubshard-when-down", "cluster-link-sendbuf-limit",
    "slowlog-log-slower-than", "slowlog-max-len", "latency-monitor-threshold",
    "notify-keyspace-events", "hash-max-listpack-entries",
    "hash-max-ziplist-entries", "hash-max-listpack-value",
    "hash-max-ziplist-value", "list-max-listpack-size", "list-max-ziplist-size",
    "list-compress-depth", "set-max-intset-entries", "set-max-listpack-entries",
    "set-max-listpack-value", "zset-max-listpack-entries",
    "zset-max-ziplist-entries", "zset-max-listpack-value",
    "zset-max-ziplist-value", "hll-sparse-max-bytes", "stream-node-max-bytes",
    "stream-node-max-entries", "activerehashing", "client-output-buffer-limit",
    "hz", "dynamic-hz", "aof-rewrite-incremental-fsync",
    "rdb-save-incremental-fsync", "lfu-log-factor", "lfu-decay-time",
    "maxmemory-clients", "oom-score-adj", "oom-score-adj-values",
    "disable-thp", "rename-command", "user", "aclfile", "acl-log-max-len",
    "loadmodule", "tls-cert-file", "tls-key-file", "tls-key-file-pass",
    "tls-client-cert-file", "tls-client-key-file", "tls-client-key-file-pass",
    "tls-dh-params-file", "tls-ca-cert-file", "tls-ca-cert-dir",
    "tls-auth-clients", "tls-replication", "tls-cluster", "tls-protocols",
    "tls-ciphers", "tls-ciphersuites", "tls-prefer-server-ciphers",
    "tls-session-caching", "tls-session-cache-size", "tls-session-cache-timeout",
    "io-threads", "io-threads-do-reads", "enable-debug-command",
    "enable-module-command", "enable-protected-configs",
    "enable-keyspace-notifications", "include", "gopher-enabled",
    "tracking-table-max-keys", "active-defrag", "active-defrag-ignore-bytes",
    "active-defrag-threshold-lower", "active-defrag-threshold-upper",
    "active-defrag-cycle-min", "active-defrag-cycle-max",
    "active-defrag-max-scan-fields", "jemalloc-bg-thread",
    "server_cpulist", "bio_cpulist", "aof_rewrite_cpulist",
    "bgsave_cpulist", "ignore-warnings", "extended-redis-compatibility",
    "cluster-announce-ip", "cluster-announce-port", "cluster-announce-bus-port",
    "multi-part-aof", "shutdown-timeout", "failover-timeout",
    "max-new-connections-per-cycle", "max-new-tls-connections-per-cycle",
    "busy-reply-threshold", "watchdog-period", "crash-log-enabled",
    "crash-memcheck-enabled", "memcheck-enabled", "use-exit-on-panic",
    "allow-warnings", "function", "search-on-replica", "skip-checksums",
}
# Directives where repeating is normal / expected.
MULTI_DIRECTIVES = {"bind", "user", "rename-command", "loadmodule", "save",
                    "include", "client-output-buffer-limit"}


def redact(text):
    """Redact secret values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(r"(?i)\b(requirepass|masterauth|tls-key-file-pass|"
                 r"tls-client-key-file-pass)\s+\S+",
                 r"\1 [REDACTED]", out)
    # ACL password tokens: >pass  <pass(remove)  #sha256hash  !hash(remove)
    out = re.sub(r"(?<=\s)[><#\!]\S+", "[REDACTED]", out)
    out = re.sub(r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token)\b"
                 r"\s*[:=]\s*\S+", r"\1=[REDACTED]", out)
    out = re.sub(r"(redis://)[^/@\s]+@", r"\1[REDACTED]@", out)
    return " ".join(out.split())[:220]


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


# --------------------------------------------------------------------- parser
def _tokens(text):
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.replace('"', " ").replace("'", " ").split()


def parse_config(text):
    """Parse redis.conf text into a list of directive dicts.

    Each entry: name (lowercase), args (token list), value (raw remainder),
    line (1-based), raw (original line, stripped). Comments and blank
    lines are skipped. A ``#`` only starts a comment at line start, because
    inside a ``user`` line ``#<hash>`` is an ACL password hash.
    """
    directives = []
    for lineno, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        name = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""
        directives.append({"name": name, "args": _tokens(rest), "value": rest,
                           "line": lineno, "raw": line})
    return directives


def directives_named(directives, name):
    return [d for d in directives if d["name"] == name]


def last(directives, name):
    found = directives_named(directives, name)
    return found[-1] if found else None


def last_value(directives, name, default=None):
    d = last(directives, name)
    if d is None or not d["args"]:
        return default
    return d["args"][0]


def _is_yes(value):
    return str(value).strip().lower() in ("yes", "true", "1", "on")


def _is_no(value):
    return str(value).strip().lower() in ("no", "false", "0", "off")


def _to_int(value, default=None):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _parse_bytes(value):
    """Parse Redis memory sizes like 512mb / 2gb / 0 into bytes."""
    if value is None:
        return None
    m = re.fullmatch(r"(\d+)\s*(b|k|kb|m|mb|g|gb)?", str(value).strip().lower())
    if not m:
        return None
    mult = {"b": 1, "k": 1000, "kb": 1024, "m": 1000 ** 2, "mb": 1024 ** 2,
            "g": 1000 ** 3, "gb": 1024 ** 3, None: 1}[m.group(2)]
    return int(m.group(1)) * mult


def _password_problems(password):
    """Return list of (severity, label) problems for a plain password."""
    problems = []
    if not password:
        return problems
    low = password.lower()
    if low in WEAK_PASSWORDS or any(w == low for w in WEAK_PASSWORDS):
        problems.append(("high", "is a well-known weak password"))
    elif password.isdigit():
        problems.append(("high", "is digits only"))
    elif len(set(password)) <= 3 and len(password) >= 6:
        problems.append(("high", "repeats very few characters"))
    if len(password) < 12:
        problems.append(("high", "is shorter than 12 characters"))
    elif len(password) < 24:
        problems.append(("medium", "is shorter than the recommended 24+ characters"))
    return problems


def _in_web_root(path):
    p = str(path).lower()
    return any(h in p for h in WEB_ROOT_HINTS)


def _in_tmp(path):
    p = str(path).strip().lower()
    return p == "/tmp" or p.startswith("/tmp/") or p.startswith("/var/tmp")


# ---------------------------------------------------------------------- audit
def audit_text(text, name="My Redis config"):
    """Audit redis.conf text. Returns score/grade/findings/config summary."""
    if not text or not str(text).strip():
        raise ValueError("empty Redis config text")
    directives = parse_config(text)
    if not directives:
        raise ValueError("no Redis directives found in the text")

    findings = []

    def add(fid, severity, title, evidence, why, fix):
        findings.append({"id": fid, "severity": severity, "title": title,
                         "evidence": redact(evidence), "why": why, "fix": fix})

    def ev(d, fallback="directive not present"):
        return f"line {d['line']}: {d['raw']}" if d else fallback

    def val(directive, default=None):
        return last_value(directives, directive, default)

    def present(directive):
        return last(directives, directive)

    # ---------------------------------------------------------- bind / network
    bind_dirs = directives_named(directives, "bind")
    bind_addrs = []
    for d in bind_dirs:
        # trailing "-::1" style optional addresses: strip leading '-'
        bind_addrs += [a.lstrip("-") for a in d["args"]]
    bind_all = any(a in ("0.0.0.0", "::", "*") for a in bind_addrs)
    loopback_only = bool(bind_addrs) and all(
        a in ("127.0.0.1", "::1", "localhost") for a in bind_addrs)
    public_addrs, private_addrs = [], []
    for a in bind_addrs:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if ip.is_global:
            public_addrs.append(a)
        elif not ip.is_loopback and not ip.is_unspecified:
            private_addrs.append(a)

    if not bind_dirs:
        add("bind-missing", "medium", "No bind directive (listens on all interfaces)",
            "bind directive not present",
            "Without bind, Redis listens on every network interface; only "
            "protected-mode then stands between it and the network.",
            "Set e.g. 'bind 127.0.0.1 -::1' or bind only your private app network.")
    elif bind_all:
        add("bind-all-interfaces", "high", "Redis binds to all interfaces (0.0.0.0/::)",
            ev(bind_dirs[-1]),
            "Anyone who can route to this host can try to talk to Redis; "
            "internet-exposed Redis instances are scanned and hijacked constantly.",
            "Bind to 127.0.0.1 or a private interface, and firewall the port.")
    if public_addrs:
        add("bind-public-ip", "high", "Redis binds to a public IP address",
            f"bind includes public address(es): {', '.join(public_addrs)}",
            "A public bind address exposes Redis beyond your private network.",
            "Bind to loopback/private addresses and reach Redis via your app tier or a VPN.")

    pm = present("protected-mode")
    protected_off = pm is not None and _is_no(val("protected-mode", "yes"))
    if protected_off:
        add("protected-mode-off", "critical" if (bind_all or not bind_dirs) else "high",
            "protected-mode is disabled",
            ev(pm),
            "Protected mode is Redis's safety net: with it off and no password, "
            "any client that can connect gets full unauthenticated access.",
            "Set 'protected-mode yes' (the default) and configure authentication.")
    elif pm is None:
        add("protected-mode-missing", "low", "protected-mode not set explicitly",
            "protected-mode directive not present",
            "The default is yes, but stating it makes the intent clear and "
            "protects against defaults changing or being overridden.",
            "Add 'protected-mode yes'.")

    port_d = present("port")
    port = _to_int(val("port"), 6379 if port_d is None else None)
    tls_port = _to_int(val("tls-port"), 0)
    if port is None:
        add("port-invalid", "medium", "port value is not a number", ev(port_d),
            "Redis will refuse to start or behave unexpectedly with an invalid port.",
            "Set a numeric port, or 'port 0' for TLS-only.")
    elif port == 6379:
        add("port-default", "low", "Redis uses the default port 6379",
            ev(port_d, "port not set (default 6379)"),
            "Scanners try 6379 first; a default port makes an exposed instance "
            "trivial to fingerprint. (Not a fix by itself -- bind/auth matter more.)",
            "Consider a non-default port, or 'port 0' with tls-port for TLS-only.")
    if port == 0 and not tls_port and not present("unixsocket"):
        add("no-listener", "medium", "port 0 with no tls-port or unixsocket",
            ev(port_d),
            "No TCP or Unix-socket listener is configured, so clients cannot "
            "connect at all -- probably a misconfiguration.",
            "Set tls-port (TLS-only) or a unixsocket, or restore a normal port.")

    # --------------------------------------------------------------- auth / ACL
    req_d = present("requirepass")
    requirepass = val("requirepass", "") or ""
    user_dirs = directives_named(directives, "user")
    acl_users = []
    for d in user_dirs:
        if d["args"]:
            acl_users.append({"name": d["args"][0], "rules": d["args"][1:],
                              "dir": d})
    default_user = next((u for u in acl_users if u["name"] == "default"), None)
    default_off = bool(default_user) and any(
        r.lower() == "off" for r in default_user["rules"])
    aclfile = present("aclfile")
    has_acl_auth = any(
        any(r.startswith((">", "#")) for r in u["rules"]) for u in acl_users)

    if not requirepass and not has_acl_auth:
        exposed = bind_all or not bind_dirs or protected_off or public_addrs
        add("no-authentication", "critical" if exposed else "high",
            "No authentication configured (no requirepass, no ACL password)",
            "no requirepass directive and no ACL user has a password",
            "Anyone who can connect can read/write/delete all data and abuse "
            "dangerous commands. Unauthenticated Redis is a classic breach path.",
            "Set a long random 'requirepass', or define ACL users with strong "
            "passwords and disable/restrict the default user.")
    if requirepass:
        for sev, label in _password_problems(requirepass):
            add("requirepass-weak", sev, f"requirepass {label}", ev(req_d),
                "Redis passwords are tried online at high speed; short or known "
                "passwords fall quickly, especially on an exposed port.",
                "Use a long random password (32+ characters) from a password manager.")
            break  # one finding is enough
    if aclfile and user_dirs:
        add("aclfile-and-user", "medium", "Both aclfile and inline user directives",
            ev(aclfile),
            "Redis refuses to start when an external ACL file and inline user "
            "definitions are combined.",
            "Keep users in one place: either the aclfile or inline user lines.")

    def acl_users_with(pred):
        return [u for u in acl_users if any(pred(r) for r in u["rules"])]

    nopass = acl_users_with(lambda r: r.lower() == "nopass")
    if nopass:
        add("acl-nopass", "critical",
            "ACL user(s) with nopass: " + ", ".join(u["name"] for u in nopass),
            ev(nopass[0]["dir"]),
            "nopass users can authenticate with any (or no) password, which "
            "removes authentication for that account entirely.",
            "Give every ACL user a strong password ('>...' or a '#<sha256>' hash).")
    allcmd = acl_users_with(lambda r: r.lower() in ("allcommands", "+@all"))
    if allcmd:
        add("acl-allcommands", "high",
            "ACL user(s) with allcommands: " + ", ".join(u["name"] for u in allcmd),
            ev(allcmd[0]["dir"]),
            "allcommands includes FLUSHALL, CONFIG, DEBUG, SHUTDOWN and other "
            "admin commands; one leaked credential means full control.",
            "Grant only the command categories the app needs, e.g. '+@read +@write -@dangerous'.")
    allkeys = acl_users_with(lambda r: r.lower() in ("allkeys", "~*"))
    if allkeys:
        add("acl-allkeys", "medium",
            "ACL user(s) can access all keys (~*): " + ", ".join(u["name"] for u in allkeys),
            ev(allkeys[0]["dir"]),
            "All-keys access lets one app read or delete every other app's data "
            "in the same instance.",
            "Scope keys with a pattern, e.g. '~app:*'.")
    dangerous_cat = acl_users_with(
        lambda r: r.lower() in ("+@dangerous", "+@admin"))
    if dangerous_cat:
        add("acl-dangerous-category", "high",
            "ACL user(s) granted @dangerous/@admin: "
            + ", ".join(u["name"] for u in dangerous_cat),
            ev(dangerous_cat[0]["dir"]),
            "The dangerous/admin categories include FLUSHALL, CONFIG, DEBUG, "
            "SHUTDOWN and ACL itself.",
            "Remove +@dangerous/+@admin and add '-@dangerous' explicitly.")
    if user_dirs and not default_user and not requirepass:
        add("acl-default-user-open", "medium",
            "ACL users defined but the default user is unrestricted",
            ev(user_dirs[0]),
            "Without a 'user default ...' line or requirepass, the default user "
            "keeps full access, bypassing your ACL design.",
            "Add 'user default off' (or restrict it) once named users exist.")
    plain_pw_users, short_pw_users, no_pw_users = [], [], []
    for u in acl_users:
        rules_low = [r.lower() for r in u["rules"]]
        if "off" in rules_low or "nopass" in rules_low or "reset" in rules_low \
                and u["name"] == "default":
            pass
        plains = [r[1:] for r in u["rules"] if r.startswith(">")]
        if plains:
            plain_pw_users.append(u)
            if any(len(p) < 12 for p in plains):
                short_pw_users.append(u)
        has_pw = any(r.startswith((">", "#")) for r in u["rules"])
        if not has_pw and "nopass" not in rules_low and "off" not in rules_low:
            no_pw_users.append(u)
    if short_pw_users:
        add("acl-weak-password", "medium",
            "ACL user(s) with a short password (<12 chars): "
            + ", ".join(u["name"] for u in short_pw_users),
            ev(short_pw_users[0]["dir"]),
            "Short ACL passwords can be brute-forced online.",
            "Use long random passwords (24+ characters) per user.")
    if plain_pw_users:
        add("acl-plaintext-password", "low",
            "ACL password(s) stored in plain text: "
            + ", ".join(u["name"] for u in plain_pw_users),
            ev(plain_pw_users[0]["dir"]),
            "Anyone who reads redis.conf learns the password. Redis supports "
            "storing a SHA-256 hash instead ('#<hash>').",
            "Replace '>password' with '#<sha256-of-password>' and lock down file permissions.")
    if no_pw_users:
        add("acl-user-no-password", "medium",
            "ACL user(s) with no password rule: "
            + ", ".join(u["name"] for u in no_pw_users),
            ev(no_pw_users[0]["dir"]),
            "A user with no password rule cannot authenticate as intended and "
            "signals an unfinished ACL setup.",
            "Add a strong password/hash, or 'off' if the user is unused.")

    # ---------------------------------------------- dangerous commands / rename
    renamed = {}
    guessable = []
    for d in directives_named(directives, "rename-command"):
        if len(d["args"]) >= 2:
            cmd, new = d["args"][0].upper(), d["args"][1]
            renamed[cmd] = new
            if new and (new.upper() == cmd or new.lower() in
                        (cmd.lower() + "2", "x" + cmd.lower(), cmd.lower() + "x",
                         "disabled", "renamed")):
                guessable.append(cmd)
    not_renamed = [c for c in DANGEROUS_COMMANDS if c not in renamed]
    if not_renamed:
        add("dangerous-commands-enabled",
            "high" if len(not_renamed) >= 6 else "medium",
            "Dangerous commands not renamed/disabled: " + ", ".join(not_renamed),
            "rename-command missing for: " + ", ".join(not_renamed),
            "FLUSHALL/CONFIG/DEBUG/SHUTDOWN/EVAL etc. let an attacker wipe data, "
            "rewrite config, or write files. Renaming (or ACL '-@dangerous') "
            "removes them from normal clients.",
            "Add e.g. 'rename-command FLUSHALL \"\"' for each, or block them via ACLs.")
    if guessable:
        add("rename-command-guessable", "low",
            "rename-command uses a guessable new name: " + ", ".join(guessable),
            "renamed to a predictable name",
            "A predictable rename (FLUSHALL2) gives no real protection.",
            "Disable with \"\" or rename to a long random string kept secret.")

    for directive, sev, label in (
            ("enable-debug-command", "high", "DEBUG command enabled"),
            ("enable-module-command", "high", "MODULE command enabled"),
            ("enable-protected-configs", "medium", "Protected configs can be changed at runtime")):
        d = present(directive)
        if d is not None and _is_yes(val(directive, "no")):
            add(directive, sev, label + f" ({directive} yes)", ev(d),
                "These switches re-enable powerful admin features that newer "
                "Redis versions keep off by default for safety.",
                f"Set '{directive} no' unless you have a specific, reviewed need.")

    # --------------------------------------------------------------------- TLS
    if not tls_port:
        if bind_all or public_addrs or not bind_dirs:
            sev = "high"
        elif private_addrs:
            sev = "medium"
        else:
            sev = "low"
        add("tls-disabled", sev, "TLS is not enabled (no tls-port)",
            "tls-port directive not present",
            "Plain Redis protocol sends passwords and data in clear text; "
            "anyone on the path can sniff or modify traffic.",
            "Configure tls-port with a certificate, and 'port 0' for TLS-only.")
    else:
        if not present("tls-cert-file"):
            add("tls-cert-missing", "high", "tls-port set but no tls-cert-file",
                ev(present("tls-port")),
                "Redis cannot serve TLS without a certificate file.",
                "Set tls-cert-file to your server certificate (PEM).")
        if not present("tls-key-file"):
            add("tls-key-missing", "high", "tls-port set but no tls-key-file",
                ev(present("tls-port")),
                "Redis cannot serve TLS without the certificate's private key.",
                "Set tls-key-file and restrict its file permissions (600).")
        if not present("tls-ca-cert-file") and not present("tls-ca-cert-dir"):
            add("tls-ca-missing", "medium", "No TLS CA certificate configured",
                "tls-ca-cert-file / tls-ca-cert-dir not present",
                "Without a CA, client-certificate authentication and proper "
                "peer verification cannot work.",
                "Set tls-ca-cert-file to your CA bundle.")
        tac = present("tls-auth-clients")
        if tac is not None and _is_no(val("tls-auth-clients", "yes")):
            add("tls-auth-clients-off", "medium",
                "tls-auth-clients no (client certificates not required)",
                ev(tac),
                "Any client that can reach the TLS port can connect (password "
                "is then the only barrier); mutual TLS adds a strong second factor.",
                "Set 'tls-auth-clients yes' and issue client certificates.")
        elif tac is None:
            add("tls-auth-clients-missing", "low",
                "tls-auth-clients not set explicitly",
                "tls-auth-clients directive not present",
                "The default is yes; stating it avoids surprises.",
                "Add 'tls-auth-clients yes'.")
        proto_d = present("tls-protocols")
        if proto_d is not None:
            protos = " ".join(proto_d["args"]).upper()
            if re.search(r"TLSV1(?![\.\d])|TLSV1\.0|TLSV1\.1", protos):
                add("tls-old-protocols", "high",
                    "Old TLS protocols allowed (TLSv1/TLSv1.1)", ev(proto_d),
                    "TLS 1.0/1.1 are deprecated and vulnerable to downgrade attacks.",
                    "Set 'tls-protocols \"TLSv1.2 TLSv1.3\"'.")
        else:
            add("tls-protocols-missing", "low", "tls-protocols not pinned",
                "tls-protocols directive not present",
                "Pinning protocols prevents accidental use of old TLS versions.",
                "Add 'tls-protocols \"TLSv1.2 TLSv1.3\"'.")
        for directive in ("tls-ciphers", "tls-ciphersuites"):
            d = present(directive)
            if d is not None and re.search(
                    r"(?i)\b(RC4|DES|3DES|NULL|EXPORT|aNULL|eNULL|MD5|ADH)\b",
                    " ".join(d["args"])):
                add("tls-weak-ciphers", "high",
                    f"Weak cipher(s) in {directive}", ev(d),
                    "Weak/NULL/export ciphers can be broken or give no encryption.",
                    "Use a modern cipher list, e.g. 'HIGH:!aNULL:!MD5'.")
        psc = present("tls-prefer-server-ciphers")
        if psc is not None and _is_no(val("tls-prefer-server-ciphers", "yes")):
            add("tls-prefer-server-ciphers-off", "low",
                "tls-prefer-server-ciphers no", ev(psc),
                "Letting clients choose can negotiate weaker ciphers.",
                "Set 'tls-prefer-server-ciphers yes'.")
    if present("replicaof") or present("slaveof"):
        tr = present("tls-replication")
        if tls_port and (tr is None or _is_no(val("tls-replication", "no"))):
            add("tls-replication-off", "medium",
                "Replication traffic is not using TLS (tls-replication no)",
                ev(tr, "tls-replication not present"),
                "Replica sync sends the full dataset; in clear text it can be "
                "sniffed or tampered with.",
                "Set 'tls-replication yes' on primary and replicas.")
    if _is_yes(val("cluster-enabled", "no")) and tls_port:
        tc = present("tls-cluster")
        if tc is None or _is_no(val("tls-cluster", "no")):
            add("tls-cluster-off", "medium",
                "Cluster bus traffic is not using TLS (tls-cluster no)",
                ev(tc, "tls-cluster not present"),
                "Cluster bus messages in clear text can be spoofed on the network.",
                "Set 'tls-cluster yes' on every node.")

    # ------------------------------------------------------------------ memory
    mm_d = present("maxmemory")
    maxmemory = _parse_bytes(val("maxmemory")) if mm_d else None
    if mm_d is None or maxmemory == 0:
        add("maxmemory-missing", "medium",
            "maxmemory not set (unlimited memory use)",
            ev(mm_d, "maxmemory directive not present"),
            "Without a cap, Redis can consume all RAM and be OOM-killed, taking "
            "the cache (and possibly the host) down.",
            "Set maxmemory to a safe fraction of RAM, e.g. 'maxmemory 2gb'.")
    policy = (val("maxmemory-policy", "noeviction") or "noeviction").lower()
    if policy == "noeviction":
        add("maxmemory-policy-noeviction", "medium",
            "maxmemory-policy is noeviction",
            ev(present("maxmemory-policy"),
               "maxmemory-policy not present (default noeviction)"),
            "When memory fills, writes start failing with OOM errors instead "
            "of evicting old keys -- an availability risk for caches.",
            "For a cache use 'allkeys-lru'/'allkeys-lfu'; keep noeviction only "
            "if Redis is your primary store and you monitor memory closely.")
    elif policy in ("allkeys-random", "volatile-random"):
        add("maxmemory-policy-random", "low",
            f"maxmemory-policy {policy} evicts randomly",
            ev(present("maxmemory-policy")),
            "Random eviction can drop hot keys and hurt hit rates unpredictably.",
            "Prefer allkeys-lru or allkeys-lfu for caches.")
    samples = _to_int(val("maxmemory-samples"))
    if samples is not None and samples < 3:
        add("maxmemory-samples-low", "low",
            "maxmemory-samples is very low", ev(present("maxmemory-samples")),
            "Tiny samples make LRU/LFU eviction close to random.",
            "Use the default 5 (or higher for accuracy).")

    # ------------------------------------------------------------- persistence
    appendonly = _is_yes(val("appendonly", "no"))
    save_dirs = directives_named(directives, "save")
    save_disabled = any(not d["args"] or d["args"] == [""] for d in save_dirs)
    if not appendonly and (save_disabled or not save_dirs):
        add("persistence-disabled", "medium",
            "No persistence (appendonly no and RDB snapshots off/absent)",
            ev(present("appendonly"), "appendonly not present"),
            "A restart or crash loses all data. Fine for a pure cache, "
            "dangerous if Redis holds anything you need.",
            "Enable 'appendonly yes' (and/or RDB save points) if data matters.")
    elif not appendonly:
        add("appendonly-off", "low", "appendonly is off (RDB snapshots only)",
            ev(present("appendonly"), "appendonly not present"),
            "With only periodic RDB snapshots you can lose minutes of writes.",
            "Consider 'appendonly yes' with appendfsync everysec.")
    if appendonly:
        fsync = (val("appendfsync", "everysec") or "everysec").lower()
        if fsync == "no":
            add("appendfsync-no", "medium", "appendfsync no (AOF may lose data)",
                ev(present("appendfsync")),
                "The OS decides when to flush, so a crash can lose a lot of writes.",
                "Use 'appendfsync everysec' (good balance) or 'always'.")
        if _is_no(val("aof-use-rdb-preamble", "yes")):
            add("aof-rdb-preamble-off", "low", "aof-use-rdb-preamble no",
                ev(present("aof-use-rdb-preamble")),
                "AOF rewrites/restarts are slower without the RDB preamble.",
                "Set 'aof-use-rdb-preamble yes'.")
    if _is_no(val("rdbchecksum", "yes")):
        add("rdbchecksum-off", "medium", "rdbchecksum no",
            ev(present("rdbchecksum")),
            "Without checksums, a corrupted RDB file may load silently.",
            "Set 'rdbchecksum yes'.")
    if _is_no(val("rdbcompression", "yes")):
        add("rdbcompression-off", "low", "rdbcompression no",
            ev(present("rdbcompression")),
            "Uncompressed RDB files are larger and slower to transfer.",
            "Set 'rdbcompression yes' unless CPU is the bottleneck.")
    if _is_no(val("stop-writes-on-bgsave-error", "yes")):
        add("stop-writes-on-bgsave-error-off", "medium",
            "stop-writes-on-bgsave-error no",
            ev(present("stop-writes-on-bgsave-error")),
            "If snapshots keep failing (disk full/permissions), Redis keeps "
            "accepting writes you may silently lose.",
            "Set 'stop-writes-on-bgsave-error yes' and alert on persistence errors.")

    dir_d = present("dir")
    dir_path = val("dir", "") or ""
    if dir_d is None:
        add("dir-missing", "low", "Working directory (dir) not set",
            "dir directive not present",
            "Redis then writes dump.rdb/AOF wherever it was started from, "
            "which may be unexpected or world-readable.",
            "Set 'dir /var/lib/redis' (owned by the redis user, mode 750).")
    elif _in_web_root(dir_path):
        add("dir-web-root", "high", "Redis data directory is inside a web root",
            ev(dir_d),
            "If dump.rdb/AOF land under the web root, they may be downloadable "
            "over HTTP -- a full data leak.",
            "Move dir outside any web-served path, e.g. /var/lib/redis.")
    elif _in_tmp(dir_path):
        add("dir-tmp", "medium", "Redis data directory is in /tmp",
            ev(dir_d),
            "/tmp is world-writable and often cleaned; data files there can be "
            "read, replaced, or deleted by other local users.",
            "Use a dedicated directory owned by the redis user.")
    elif dir_path == "/":
        add("dir-root", "low", "Redis working directory is /", ev(dir_d),
            "Writing data files at the filesystem root is messy and may fail "
            "or clash with other services.",
            "Set 'dir /var/lib/redis'.")
    dbfile = val("dbfilename", "dump.rdb") or "dump.rdb"
    if ".." in dbfile or dbfile.startswith("/"):
        add("dbfilename-path", "high", "dbfilename contains a path/traversal",
            ev(present("dbfilename")),
            "A path in dbfilename can write the RDB outside the data directory.",
            "Use a plain filename like 'dump.rdb' and control location via dir.")
    elif dbfile == "dump.rdb" and _in_web_root(dir_path):
        add("dbfilename-default-webroot", "medium",
            "Default dump.rdb name inside a web root",
            ev(present("dbfilename"), "dbfilename not present (default dump.rdb)"),
            "Attackers guess /dump.rdb first when hunting exposed Redis data.",
            "Move dir out of the web root (renaming alone is not a fix).")

    # ------------------------------------------------------- logging / process
    logfile_d = present("logfile")
    logfile = val("logfile", "") or ""
    if logfile_d is None or logfile == "":
        add("logfile-missing", "low", "No logfile set (logs go to stdout)",
            ev(logfile_d, "logfile directive not present"),
            "Without a log file (or journal capture) you lose the audit trail "
            "after a restart. Fine only if your init system captures stdout.",
            "Set 'logfile /var/log/redis/redis.log' or ensure journald capture.")
    elif _in_web_root(logfile) or _in_tmp(logfile):
        add("logfile-unsafe-path", "medium",
            "Log file is in a web root or /tmp", ev(logfile_d),
            "Logs can leak client IPs/commands and should not be web-readable "
            "or in a world-writable directory.",
            "Log to /var/log/redis/ with restricted permissions.")
    loglevel = (val("loglevel", "notice") or "notice").lower()
    if loglevel == "debug":
        add("loglevel-debug", "medium", "loglevel debug", ev(present("loglevel")),
            "Debug logging is verbose, slows Redis, and may record sensitive detail.",
            "Use 'loglevel notice' in production.")
    elif loglevel == "verbose":
        add("loglevel-verbose", "low", "loglevel verbose", ev(present("loglevel")),
            "Verbose logging adds noise and some overhead in production.",
            "Use 'loglevel notice' unless troubleshooting.")

    supervised = (val("supervised", "no") or "no").lower()
    daemonize = _is_yes(val("daemonize", "no"))
    if supervised == "no" and daemonize:
        add("supervised-off-daemonize", "low",
            "daemonize yes but supervised no",
            ev(present("supervised"), "supervised not present"),
            "If you run under systemd/upstart, Redis should report readiness "
            "('supervised auto/systemd') so the init system tracks it correctly.",
            "Set 'supervised auto' (or systemd) when using an init system.")
    if daemonize and not present("pidfile"):
        add("pidfile-missing", "low", "daemonize yes but no pidfile",
            ev(present("daemonize")),
            "Init scripts and monitoring need the pidfile to manage the process.",
            "Set 'pidfile /var/run/redis/redis.pid'.")
    pidfile = val("pidfile", "") or ""
    if pidfile and _in_tmp(pidfile):
        add("pidfile-tmp", "medium", "pidfile is in /tmp", ev(present("pidfile")),
            "A pidfile in a world-writable directory can be spoofed by local users.",
            "Put the pidfile in /var/run/redis/.")

    # ------------------------------------------------------------- connections
    timeout = _to_int(val("timeout"), 0 if present("timeout") is None else None)
    if timeout == 0:
        add("timeout-zero", "low", "Idle client timeout is 0 (never disconnect)",
            ev(present("timeout"), "timeout not present (default 0)"),
            "Idle/abandoned connections pile up and can exhaust maxclients.",
            "Set e.g. 'timeout 300' if your clients reconnect cleanly.")
    keepalive = _to_int(val("tcp-keepalive"),
                         300 if present("tcp-keepalive") is None else None)
    if keepalive == 0:
        add("tcp-keepalive-off", "low", "tcp-keepalive 0 (disabled)",
            ev(present("tcp-keepalive")),
            "Dead peers are detected late, holding connections and memory.",
            "Set 'tcp-keepalive 300'.")
    maxclients = _to_int(val("maxclients"))
    if maxclients is not None and maxclients > 50000:
        add("maxclients-huge", "medium", "maxclients is extremely high",
            ev(present("maxclients")),
            "A huge client cap invites connection-flood resource exhaustion.",
            "Size maxclients to real need (default 10000) and rate-limit at the firewall.")
    elif maxclients is not None and maxclients < 100:
        add("maxclients-tiny", "low", "maxclients is very small",
            ev(present("maxclients")),
            "A tiny cap can refuse legitimate clients under load.",
            "Raise maxclients to fit your app's connection pool.")
    backlog = _to_int(val("tcp-backlog"))
    if backlog is not None and backlog < 128:
        add("tcp-backlog-low", "low", "tcp-backlog is low",
            ev(present("tcp-backlog")),
            "A small listen backlog drops connection bursts.",
            "Use the default 511 (and check net.core.somaxconn).")

    # ------------------------------------------------------------ observability
    slow = _to_int(val("slowlog-log-slower-than"),
                   10000 if present("slowlog-log-slower-than") is None else None)
    if slow is not None and slow < 0:
        add("slowlog-disabled", "low", "Slow log is disabled",
            ev(present("slowlog-log-slower-than")),
            "Without the slow log you cannot spot abusive/expensive commands.",
            "Set 'slowlog-log-slower-than 10000'.")
    elif slow == 0:
        add("slowlog-everything", "low", "Slow log records every command (0)",
            ev(present("slowlog-log-slower-than")),
            "Logging everything adds overhead and floods the slow log.",
            "Set 'slowlog-log-slower-than 10000' (microseconds).")
    slow_len = _to_int(val("slowlog-max-len"),
                       128 if present("slowlog-max-len") is None else None)
    if slow_len is not None and slow_len < 128:
        add("slowlog-max-len-low", "low", "slowlog-max-len is small",
            ev(present("slowlog-max-len")),
            "A short slow log rotates away evidence quickly.",
            "Use at least 128 (default).")
    latency = _to_int(val("latency-monitor-threshold"),
                      0 if present("latency-monitor-threshold") is None else None)
    if latency == 0:
        add("latency-monitor-off", "low", "Latency monitor is off (threshold 0)",
            ev(present("latency-monitor-threshold"),
               "latency-monitor-threshold not present (default 0)"),
            "Latency spikes (fork, AOF fsync, eviction) go unrecorded.",
            "Set 'latency-monitor-threshold 100'.")
    nke = (val("notify-keyspace-events", "") or "")
    if nke and ("A" in nke or nke.upper() == "AKE"):
        add("notify-keyspace-events-all", "low",
            "Keyspace notifications enabled for all event classes",
            ev(present("notify-keyspace-events")),
            "All-events notifications cost CPU and can leak key activity to "
            "any subscriber.",
            "Enable only the classes you need, e.g. 'Ex' for expirations.")

    # ------------------------------------------------------- replication/cluster
    replica_d = present("replicaof") or present("slaveof")
    if replica_d is not None:
        if not val("masterauth"):
            add("replica-no-masterauth", "high",
                "Replica has no masterauth for its primary", ev(replica_d),
                "If the primary requires auth, replication fails; if it does "
                "not, the primary is unauthenticated -- either way fix auth.",
                "Set 'masterauth <primary-password>' (and masteruser if using ACLs).")
        else:
            for sev, label in _password_problems(val("masterauth")):
                add("masterauth-weak", "medium" if sev == "high" else sev,
                    f"masterauth {label}", ev(present("masterauth")),
                    "The replication password protects the full dataset sync.",
                    "Use the primary's long random password.")
                break
        if _is_no(val("replica-read-only", "yes")):
            add("replica-writable", "high", "replica-read-only no (writable replica)",
                ev(present("replica-read-only")),
                "Writes to a replica diverge from the primary and are lost on "
                "resync; they can also be abused to plant data.",
                "Set 'replica-read-only yes'.")
        if _is_no(val("replica-serve-stale-data", "yes")) is False and \
                present("replica-serve-stale-data") is None:
            pass  # default yes is a documented trade-off; no finding
    if _is_yes(val("cluster-enabled", "no")):
        ccf = val("cluster-config-file", "") or ""
        if ccf and (_in_tmp(ccf) or _in_web_root(ccf)):
            add("cluster-config-unsafe-path", "medium",
                "cluster-config-file is in /tmp or a web root",
                ev(present("cluster-config-file")),
                "The cluster state file must persist and stay private; /tmp or "
                "web roots risk loss/tampering.",
                "Keep it in the Redis data directory.")
        if _is_no(val("cluster-require-full-coverage", "yes")):
            add("cluster-full-coverage-off", "medium",
                "cluster-require-full-coverage no",
                ev(present("cluster-require-full-coverage")),
                "The cluster keeps serving with some hash slots uncovered, "
                "which can hide data-loss/availability problems.",
                "Keep 'cluster-require-full-coverage yes' unless you accept partial outages.")
        cnt = _to_int(val("cluster-node-timeout"))
        if cnt is not None and cnt < 5000:
            add("cluster-node-timeout-low", "low",
                "cluster-node-timeout is very low", ev(present("cluster-node-timeout")),
                "Tiny timeouts cause flapping failovers under brief network blips.",
                "Use at least 15000 ms in production.")

    # ---------------------------------------------------------- modules/socket
    modules = directives_named(directives, "loadmodule")
    if modules:
        risky = [d for d in modules if d["args"] and
                 (_in_tmp(d["args"][0]) or _in_web_root(d["args"][0]))]
        if risky:
            add("loadmodule-unsafe-path", "high",
                "Module loaded from /tmp or a web root", ev(risky[0]),
                "A module is native code inside Redis; loading it from a "
                "writable/web path is remote-code-execution waiting to happen.",
                "Load modules only from root-owned, non-writable paths.")
        else:
            add("loadmodule-present", "medium",
                f"{len(modules)} Redis module(s) loaded (loadmodule)",
                ev(modules[0]),
                "Modules run native code with full Redis privileges; only load "
                "modules you trust and keep them updated.",
                "Audit each module's source/version; remove unused modules.")
    sock = present("unixsocket")
    if sock is not None:
        perm = val("unixsocketperm")
        if perm is None:
            add("unixsocketperm-missing", "low",
                "unixsocket set but unixsocketperm not specified", ev(sock),
                "The default 700 may not match your app user; state it explicitly.",
                "Set 'unixsocketperm 770' (or 700) to match your group model.")
        elif str(perm).strip() in ("777", "0777"):
            add("unixsocketperm-777", "high", "unixsocketperm 777 (world-writable socket)",
                ev(present("unixsocketperm")),
                "Any local user can connect to Redis through the socket.",
                "Use 770 with a dedicated group, or 700.")
        elif str(perm).strip() in ("666", "0666", "776", "766"):
            add("unixsocketperm-loose", "medium",
                "unixsocketperm grants world access", ev(present("unixsocketperm")),
                "Other local users can reach Redis through the socket.",
                "Use 770/700 and group membership for your app.")
        sock_path = val("unixsocket", "") or ""
        if sock_path and _in_tmp(sock_path):
            add("unixsocket-tmp", "medium", "Unix socket is in /tmp", ev(sock),
                "Sockets in world-writable directories invite spoofing/symlink tricks.",
                "Put the socket in /var/run/redis/.")

    # -------------------------------------------------------------------- misc
    for d in directives_named(directives, "include"):
        inc = d["args"][0] if d["args"] else ""
        if _in_tmp(inc) or _in_web_root(inc):
            add("include-unsafe-path", "medium",
                "Included config file is in /tmp or a web root", ev(d),
                "Whoever can write that file controls Redis configuration.",
                "Include only root-owned files from /etc/redis/.")
        else:
            add("include-present", "info",
                "Config includes another file (audit it too)", ev(d),
                "Settings in the included file override/are overridden by this "
                "one; this audit only saw the text you pasted.",
                "Audit the included file as well.")
    if _is_no(val("activerehashing", "yes")):
        add("activerehashing-off", "low", "activerehashing no",
            ev(present("activerehashing")),
            "Disabling active rehashing can degrade hash-table performance.",
            "Set 'activerehashing yes'.")
    io_threads = _to_int(val("io-threads"))
    if io_threads is not None and io_threads > 16:
        add("io-threads-huge", "low", "io-threads is very high",
            ev(present("io-threads")),
            "Excess I/O threads waste CPU and can hurt latency.",
            "Keep io-threads at or below your CPU core count.")
    if _is_yes(val("active-defrag", "no")):
        pass  # a legitimate tuning choice
    encoding_huge = []
    for directive, limit in (("hash-max-listpack-entries", 1024),
                             ("hash-max-ziplist-entries", 1024),
                             ("set-max-intset-entries", 4096),
                             ("zset-max-listpack-entries", 1024),
                             ("zset-max-ziplist-entries", 1024)):
        v = _to_int(val(directive))
        if v is not None and v > limit:
            encoding_huge.append(directive)
    if encoding_huge:
        add("encoding-thresholds-huge", "low",
            "Compact-encoding thresholds are very large: " + ", ".join(encoding_huge),
            "directives: " + ", ".join(encoding_huge),
            "Huge listpack/intset thresholds make single operations O(n) and "
            "can stall Redis (a latency/DoS concern).",
            "Keep defaults (512/128) unless you have measured a need.")
    databases = _to_int(val("databases"))
    if databases is not None and databases > 1024:
        add("databases-huge", "low", "databases count is very large",
            ev(present("databases")),
            "Thousands of logical DBs complicate ACLs, backups and monitoring.",
            "Prefer key prefixes/namespaces over many logical DBs.")
    for d in directives_named(directives, "client-output-buffer-limit"):
        if len(d["args"]) >= 2 and d["args"][0].lower() == "pubsub" \
                and _parse_bytes(d["args"][1]) == 0:
            add("pubsub-buffer-unlimited", "medium",
                "Pub/Sub client output buffer hard limit is 0 (unlimited)", ev(d),
                "A slow subscriber can make Redis buffer without bound and OOM.",
                "Set a finite hard limit, e.g. 'client-output-buffer-limit pubsub 32mb 8mb 60'.")

    # duplicates + unknown directives (hygiene)
    seen = {}
    for d in directives:
        seen.setdefault(d["name"], []).append(d)
    dupes = [n for n, ds in seen.items()
             if len(ds) > 1 and n not in MULTI_DIRECTIVES]
    if dupes:
        add("duplicate-directives", "low",
            "Directive(s) set more than once (last wins): " + ", ".join(sorted(dupes)),
            "duplicates: " + ", ".join(sorted(dupes)),
            "Duplicate settings confuse reviewers; the effective value is the last one.",
            "Keep one line per directive.")
    unknown = sorted({d["name"] for d in directives} - KNOWN_DIRECTIVES)
    if unknown:
        add("unknown-directives", "info",
            "Unrecognised directive(s): " + ", ".join(unknown),
            "unknown: " + ", ".join(unknown),
            "Typos make Redis refuse to start; newer directives may simply be "
            "unknown to this auditor.",
            "Check spelling against your Redis version's redis.conf.")

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["title"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    config = {
        "directive_count": len(directives),
        "bind": bind_addrs or "(not set)",
        "port": port,
        "tls_port": tls_port or 0,
        "protected_mode": val("protected-mode", "yes (default)"),
        "requirepass_set": bool(requirepass),
        "acl_users": [u["name"] for u in acl_users],
        "maxmemory": val("maxmemory", "(not set)"),
        "maxmemory_policy": policy,
        "appendonly": "yes" if appendonly else "no",
        "dir": dir_path or "(not set)",
        "cluster_enabled": _is_yes(val("cluster-enabled", "no")),
        "modules_loaded": len(modules),
        "renamed_commands": sorted(renamed),
    }
    return {"name": name, "score": score, "grade": grade_for(score),
            "findings": findings, "counts": counts, "config": config}

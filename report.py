"""Markdown report export."""


def to_markdown(audit):
    lines = [f"# Redis Config Security Audit — {audit.get('name', '')}", "",
             f"**Score:** {audit.get('score')}/100  **Grade:** {audit.get('grade')}",
             "",
             "> Offline analysis of redis.conf text only — no Redis server was "
             "contacted. Only audit config you own or have written permission "
             "to test. Secret values are redacted.", "",
             "## Config summary", ""]
    cfg = audit.get("config") or {}
    for k in ("directive_count", "bind", "port", "tls_port", "protected_mode",
              "requirepass_set", "acl_users", "maxmemory", "maxmemory_policy",
              "appendonly", "dir", "cluster_enabled", "modules_loaded",
              "renamed_commands"):
        if k in cfg:
            lines.append(f"- **{k}:** `{cfg[k]}`")
    lines += ["", "## Findings", ""]
    if not audit.get("findings"):
        lines.append("No findings. This Redis config looks good.")
    for f in audit.get("findings", []):
        lines += [f"### [{f['severity'].upper()}] {f['title']}", "",
                  f"**ID:** `{f.get('id', '')}`", "",
                  f.get("why", ""), "",
                  f"**Evidence:** `{f.get('evidence', '')}`", "",
                  f"**Fix:** {f['fix']}", ""]
    lines += ["---", "", "BY: KADIM Mohamed", ""]
    return "\n".join(lines)

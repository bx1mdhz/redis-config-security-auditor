"""Demo redis.conf examples: good / mixed / bad. Fictional examples only.

Passwords/hashes below are fake demo values, never used anywhere real.
Never put real secrets in a redis.conf you share.
"""
from checker import audit_text

GOOD = """
bind 127.0.0.1 -::1
protected-mode yes
port 0
tls-port 6380
tls-cert-file /etc/redis/tls/redis.crt
tls-key-file /etc/redis/tls/redis.key
tls-ca-cert-file /etc/redis/tls/ca.crt
tls-auth-clients yes
tls-protocols "TLSv1.2 TLSv1.3"
tls-prefer-server-ciphers yes
tls-replication yes
tls-cluster yes
tcp-backlog 511
unixsocket /var/run/redis/redis.sock
unixsocketperm 770
timeout 300
tcp-keepalive 300
daemonize no
supervised auto
pidfile /var/run/redis/redis.pid
loglevel notice
logfile /var/log/redis/redis.log
databases 16
user default off
user app on #9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 ~app:* +@read +@write -@dangerous
enable-debug-command no
enable-module-command no
enable-protected-configs no
rename-command FLUSHALL ""
rename-command FLUSHDB ""
rename-command CONFIG ""
rename-command DEBUG ""
rename-command SHUTDOWN ""
rename-command EVAL ""
rename-command EVALSHA ""
rename-command KEYS ""
rename-command MIGRATE ""
rename-command MODULE ""
rename-command ACL ""
rename-command CLUSTER ""
rename-command SAVE ""
rename-command BGSAVE ""
rename-command REPLICAOF ""
rename-command SLAVEOF ""
rename-command SWAPDB ""
rename-command FUNCTION ""
rename-command SCRIPT ""
maxclients 10000
maxmemory 2gb
maxmemory-policy allkeys-lru
maxmemory-samples 5
lazyfree-lazy-eviction yes
appendonly yes
appendfsync everysec
aof-use-rdb-preamble yes
save 3600 1
save 300 100
save 60 10000
stop-writes-on-bgsave-error yes
rdbcompression yes
rdbchecksum yes
dir /var/lib/redis
dbfilename dump.rdb
cluster-enabled no
slowlog-log-slower-than 10000
slowlog-max-len 128
latency-monitor-threshold 100
notify-keyspace-events ""
hash-max-listpack-entries 512
activerehashing yes
io-threads 4
active-defrag yes
client-output-buffer-limit pubsub 32mb 8mb 60
"""

MIXED = """
bind 192.168.1.10
protected-mode yes
port 6379
requirepass Xk9mQ2vLp7Zr4Nt8Ws3Yb6Hc
rename-command FLUSHALL ""
rename-command FLUSHDB ""
rename-command CONFIG ""
rename-command DEBUG ""
rename-command SHUTDOWN ""
rename-command EVAL ""
rename-command EVALSHA ""
rename-command KEYS ""
rename-command MIGRATE ""
rename-command MODULE ""
rename-command ACL ""
rename-command CLUSTER ""
rename-command SAVE ""
rename-command BGSAVE ""
rename-command REPLICAOF ""
maxmemory 1gb
maxmemory-policy noeviction
appendonly no
save 900 1
save 300 10
dir /var/lib/redis
logfile /var/log/redis/redis.log
loglevel notice
supervised auto
timeout 0
"""

BAD = """
bind 0.0.0.0
protected-mode no
port 6379
user admin on nopass ~* allcommands +@dangerous
enable-debug-command yes
enable-module-command yes
enable-protected-configs yes
loadmodule /tmp/evil.so
include /tmp/extra.conf
unixsocket /tmp/redis.sock
unixsocketperm 777
timeout 0
tcp-keepalive 0
daemonize yes
supervised no
loglevel debug
maxclients 100000
appendonly no
save ""
stop-writes-on-bgsave-error no
rdbcompression no
rdbchecksum no
dir /var/www/html
replicaof 203.0.113.10 6379
masterauth redis
replica-read-only no
slowlog-log-slower-than -1
slowlog-max-len 16
latency-monitor-threshold 0
notify-keyspace-events AKE
"""

DEMO_CONFIGS = {"good": GOOD, "mixed": MIXED, "bad": BAD}
DEMO_NAMES = {"good": "Demo: hardened Redis", "mixed": "Demo: mixed Redis",
              "bad": "Demo: exposed Redis"}


def run_demo(key):
    if key not in DEMO_CONFIGS:
        return None
    result = audit_text(DEMO_CONFIGS[key], DEMO_NAMES[key])
    result["demo_key"] = key
    return result

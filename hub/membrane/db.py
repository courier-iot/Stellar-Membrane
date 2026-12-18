"""SQLite storage. One connection guarded by a lock; fine for a home hub."""
import json
import sqlite3
import threading
import time

from . import config

_lock = threading.RLock()
_conn = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT UNIQUE,
    ip TEXT,
    hostname TEXT,
    name TEXT,
    kind TEXT DEFAULT 'unknown',
    trusted INTEGER DEFAULT 0,
    random_mac INTEGER DEFAULT 0,
    first_seen REAL,
    last_seen REAL,
    online INTEGER DEFAULT 1,
    open_ports TEXT DEFAULT '[]',
    notes TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL,
    level TEXT,
    category TEXT,
    title TEXT,
    detail TEXT,
    device_ip TEXT,
    dedupe TEXT,
    acked INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT UNIQUE,
    source TEXT,
    device_ip TEXT,
    severity TEXT,
    title TEXT,
    detail TEXT,
    fix TEXT,
    first_seen REAL,
    last_seen REAL,
    status TEXT DEFAULT 'open',
    ignored INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS dns_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL,
    client TEXT,
    qname TEXT,
    qtype TEXT,
    flagged TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_log(ts);
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    kind TEXT,
    hostname TEXT,
    ip TEXT,
    platform TEXT,
    first_seen REAL,
    last_seen REAL,
    last_report TEXT,
    known_procs TEXT DEFAULT '[]',
    offline_alerted INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL,
    agent_id TEXT,
    bytes_sent INTEGER,
    bytes_recv INTEGER
);
CREATE INDEX IF NOT EXISTS idx_traffic ON traffic(agent_id, ts);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
"""


def conn():
    global _conn
    if _conn is None:
        config.ensure_dirs()
        _conn = sqlite3.connect(config.DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL")
        _conn.executescript(SCHEMA)
        _conn.commit()
    return _conn


def q(sql, args=(), one=False):
    with _lock:
        cur = conn().execute(sql, args)
        rows = [dict(r) for r in cur.fetchall()]
    return (rows[0] if rows else None) if one else rows


def x(sql, args=()):
    with _lock:
        cur = conn().execute(sql, args)
        conn().commit()
        return cur.lastrowid


def many(sql, rows):
    with _lock:
        conn().executemany(sql, rows)
        conn().commit()


def kv_get(k, default=None):
    r = q("SELECT v FROM kv WHERE k=?", (k,), one=True)
    if not r:
        return default
    try:
        return json.loads(r["v"])
    except ValueError:
        return default


def kv_set(k, v):
    x("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, json.dumps(v)))


def now():
    return time.time()

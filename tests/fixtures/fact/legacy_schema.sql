-- The schema of the store before `facts`. Test fixtures write such beskar.db files, so moving an old
-- store over (src/fact/migrate.rs) stays tested against the format on disk.
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS engagements(id INTEGER PRIMARY KEY, label TEXT, created INTEGER NOT NULL, last_touched INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL REFERENCES engagements(id), host TEXT NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER, UNIQUE(engagement_id, host));
CREATE TABLE IF NOT EXISTS services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT, product TEXT, version TEXT, extra TEXT, tunnel TEXT, fingerprint TEXT, scripts TEXT, last_seen INTEGER, PRIMARY KEY(target_id,port,proto));
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, target_id INTEGER, port INTEGER, proto TEXT, rule_id TEXT, fingerprint TEXT, risk TEXT, cmd TEXT, why TEXT, status TEXT, evidence TEXT, exit_code INTEGER, secs REAL, output_path TEXT, started INTEGER);
CREATE INDEX IF NOT EXISTS runs_lookup ON runs(target_id,port,proto,rule_id);
CREATE TABLE IF NOT EXISTS lessons(key TEXT, rule_id TEXT, runs INTEGER DEFAULT 0, hits INTEGER DEFAULT 0, infos INTEGER DEFAULT 0, negs INTEGER DEFAULT 0, last_hit_target TEXT DEFAULT '', last_hit_evidence TEXT DEFAULT '', last_hit_ts INTEGER DEFAULT 0, PRIMARY KEY(key,rule_id));
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, key TEXT, note TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS credentials(target_id INTEGER, principal TEXT, secret TEXT, kind TEXT, source_rule TEXT, run_id INTEGER, port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id,principal,secret));
CREATE TABLE IF NOT EXISTS access_levels(target_id INTEGER, principal TEXT, level TEXT, source_rule TEXT, run_id INTEGER, port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id,principal,level));
CREATE TABLE IF NOT EXISTS findings(target_id INTEGER NOT NULL, source TEXT NOT NULL, ref TEXT NOT NULL, name TEXT, cve TEXT, severity TEXT, port INTEGER, proto TEXT, service TEXT, source_rule TEXT, evidence TEXT, last_seen INTEGER NOT NULL, PRIMARY KEY(target_id,source,ref));

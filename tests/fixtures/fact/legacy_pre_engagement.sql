-- A legacy store as releases before engagements wrote it: targets(host UNIQUE), no engagements
-- table, no engagement_id column (the shape src/store.rs::migrate_targets upgrades). Used by the
-- src/fact/migrate.rs tests: the copy-only migration must read it without upgrading it.
CREATE TABLE targets(id INTEGER PRIMARY KEY, host TEXT UNIQUE NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER);
INSERT INTO targets(id,host,first_seen,last_seen,authorized_at) VALUES(7,'10.1.1.1',100,200,300),(9,'legacy.box',100,150,NULL);
CREATE TABLE services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT, product TEXT, version TEXT, extra TEXT, tunnel TEXT, fingerprint TEXT, scripts TEXT, last_seen INTEGER, PRIMARY KEY(target_id,port,proto));
INSERT INTO services(target_id,port,proto,state,name,canon,product,version,extra,tunnel,fingerprint,scripts,last_seen)
    VALUES(7,22,'tcp','open','ssh','ssh','OpenSSH','8.2','','','ssh|openssh|8.2|','',250);
CREATE TABLE runs(id INTEGER PRIMARY KEY, target_id INTEGER, port INTEGER, proto TEXT, rule_id TEXT, fingerprint TEXT, risk TEXT, cmd TEXT, why TEXT, status TEXT, evidence TEXT, exit_code INTEGER, secs REAL, output_path TEXT, started INTEGER);
INSERT INTO runs VALUES(3,7,22,'tcp','ssh-audit','ssh|openssh|8.2|','safe','ssh-audit 10.1.1.1','audit','info','kex ok',0,2.5,'/loot/old',260);
CREATE TABLE lessons(key TEXT, rule_id TEXT, runs INTEGER DEFAULT 0, hits INTEGER DEFAULT 0, infos INTEGER DEFAULT 0, negs INTEGER DEFAULT 0, last_hit_target TEXT DEFAULT '', last_hit_evidence TEXT DEFAULT '', last_hit_ts INTEGER DEFAULT 0, PRIMARY KEY(key,rule_id));
INSERT INTO lessons(key,rule_id,runs,infos) VALUES('ssh|openssh','ssh-audit',1,1);

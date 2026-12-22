//! `StoreHandle`: the one read-write path into the database. One writer thread owns the read-write
//! connection; reads go through a read-only pool. The writer batches requests into one transaction,
//! each in its own savepoint, and replies only after the commit, so a caller that got `Ok` can read
//! its own write straight away.
use super::merge;
use super::migrate;
use super::model::{Confidence, Fact, FactKind, FactRecord, Provenance, Proto, ScopeStatus, Subject, User};
use super::sanitize;
use crate::event::ApprovalKind;
use crate::lane::model::{Mode, Risk};
use crate::sched::{Classification, LaneState};
use rusqlite::{named_params, Connection, OpenFlags, OptionalExtension};
use serde_json::Value;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    NotImplemented,
    /// SQLite or migration error, with context.
    Db(String),
    /// The writer thread is gone.
    Closed,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::NotImplemented => f.write_str("not implemented yet"),
            StoreError::Db(e) => write!(f, "store: {}", e),
            StoreError::Closed => f.write_str("store writer is gone"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> StoreError {
        StoreError::Db(e.to_string())
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> StoreError {
        StoreError::Db(format!("json: {}", e))
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// What one upsert did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpsertResult {
    pub fact_id: i64,
    pub novelty: Novelty,
    pub scope: ScopeStatus,
    pub depth: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Novelty {
    New,
    Changed { fields: Vec<&'static str> },
    Unchanged,
}

/// Requests per writer transaction.
pub const MAX_BATCH: usize = 256;

/// Read-only connections kept open in the pool.
const POOL_IDLE: usize = 4;

/// How long a connection waits on another process's lock.
const BUSY: Duration = Duration::from_secs(30);

/// What the writer hands back after running a job: whether to keep its savepoint, and how to send
/// the reply once the transaction's fate is known.
pub struct JobOutcome {
    ok: bool,
    deliver: Box<dyn FnOnce(Result<()>) + Send>,
}

/// A unit of work for the writer thread. It receives the connection, or the error that kept the
/// writer from opening a transaction.
pub type Job = Box<dyn FnOnce(Result<&Connection>) -> JobOutcome + Send>;

/// A request to the writer thread. Every request carries its own reply channel inside the job.
pub enum StoreReq {
    Job(Job),
}

/// Read-only connections, used on `spawn_blocking`.
#[derive(Clone, Debug)]
pub struct ReadPool {
    path: PathBuf,
    idle: Arc<Mutex<Vec<Connection>>>,
}

impl ReadPool {
    fn new(path: &Path) -> ReadPool {
        ReadPool { path: path.to_path_buf(), idle: Arc::new(Mutex::new(Vec::new())) }
    }

    fn take(&self) -> Result<Connection> {
        if let Some(c) = self.idle.lock().ok().and_then(|mut v| v.pop()) {
            return Ok(c);
        }
        let c = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_URI)?;
        c.busy_timeout(BUSY)?;
        c.execute_batch("PRAGMA query_only = ON;")?;
        Ok(c)
    }

    fn give_back(&self, c: Connection) {
        if let Ok(mut v) = self.idle.lock() {
            if v.len() < POOL_IDLE {
                v.push(c);
            }
        }
    }

    /// Run `f` on a pooled read-only connection, on the blocking thread pool.
    pub async fn run<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let pool = self.clone();
        tokio::task::spawn_blocking(move || {
            let c = pool.take()?;
            let r = f(&c);
            pool.give_back(c);
            r
        })
        .await
        .map_err(|e| StoreError::Db(format!("read task: {}", e)))?
    }
}

#[derive(Clone)]
pub struct StoreHandle {
    tx: mpsc::Sender<StoreReq>,
    ro: ReadPool,
}

/// Current time, seconds since the epoch.
pub(crate) fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Open the read-write connection with the pragmas the store relies on.
pub(crate) fn open_rw(path: &Path) -> Result<Connection> {
    let c = Connection::open(path)?;
    c.busy_timeout(BUSY)?;
    // refuse a legacy beskar.db: the new store never writes into the legacy file
    let legacy_table: Option<String> = c.query_row("SELECT type FROM sqlite_master WHERE name='services'", [], |r| r.get(0)).optional()?;
    if legacy_table.as_deref() == Some("table") {
        return Err(StoreError::Db(format!("{} is a legacy store (it has a services table); the v2 store never writes into it", path.display())));
    }
    let _mode: String = c.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
    // enforce the REFERENCES (rusqlite's bundled SQLite defaults to this; set here so the store
    // does not depend on the build)
    c.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;")?;
    Ok(c)
}

impl StoreHandle {
    /// `<data>/beskar.db`. [`StoreHandle::open`] moves a store still named `beskar-v2.db` here on
    /// first use.
    pub fn default_path() -> PathBuf {
        crate::store::db_path()
    }

    /// Runs the migrations and spawns the writer thread.
    ///
    /// Opening the canonical `<dir>/beskar.db` first runs the one-time cutover (`migrate::cutover`),
    /// backing up both stores. If it cannot run now it is deferred: this opens `beskar-v2.db` and records
    /// why in `meta.legacy_copy_error`; a later open finishes it.
    pub fn open(path: &Path) -> Result<StoreHandle> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| StoreError::Db(format!("cannot create {}: {}", dir.display(), e)))?;
        }
        let canonical = path.file_name().is_some_and(|n| n == migrate::STORE_FILE);
        let (path, cutover) = if canonical {
            match migrate::cutover(path) {
                migrate::Cutover::Deferred { reason } => (migrate::pre_cutover_path(path), Some(Err(reason))),
                done => (path.to_path_buf(), Some(Ok(done))),
            }
        } else {
            (path.to_path_buf(), None)
        };
        let conn = open_rw(&path).map_err(|e| match &cutover {
            Some(Err(why)) => StoreError::Db(format!("{} (and the store cutover is deferred: {})", e, why)),
            _ => e,
        })?;
        migrate::create_schema(&conn)?;
        match cutover {
            Some(Err(reason)) => {
                // copy what the old store has, so the commands still show it
                let legacy = path.with_file_name(migrate::STORE_FILE);
                let mut msg = reason;
                if migrate::shape(&legacy) == migrate::Shape::Legacy {
                    if let Err(e) = migrate::migrate_facts_v1(&conn, &legacy) {
                        msg = format!("{}; the copy from it failed too: {}", msg, e);
                    }
                }
                tracing::warn!(store = %path.display(), reason = %msg, "store cutover deferred");
                migrate::set_meta(&conn, "legacy_copy_error", &msg)?;
            }
            Some(Ok(migrate::Cutover::Done(r))) => {
                for line in r.lines(&path) {
                    eprintln!("  {} {}", crate::ui::steel("›"), line);
                }
                migrate::set_meta(&conn, "cutover_at", &now().to_string())?;
                migrate::set_meta(&conn, "cutover_backup", &r.backup_dir.display().to_string())?;
                if let Some(l) = &r.legacy_kept {
                    migrate::set_meta(&conn, "cutover_legacy_kept", &l.display().to_string())?;
                }
                conn.execute("DELETE FROM meta WHERE key='legacy_copy_error'", [])?;
            }
            Some(Ok(_)) => {
                conn.execute("DELETE FROM meta WHERE key='legacy_copy_error'", [])?;
            }
            None => {}
        }
        let (tx, rx) = mpsc::channel(1024);
        std::thread::Builder::new().name("beskar-store".into()).spawn(move || writer_loop(conn, rx)).map_err(|e| StoreError::Db(format!("cannot start the store writer: {}", e)))?;
        Ok(StoreHandle { tx, ro: ReadPool::new(&path) })
    }

    /// The database file this handle writes.
    pub fn path(&self) -> &Path {
        &self.ro.path
    }

    /// Run `f` on the writer thread inside the current transaction (its own savepoint). An `Err`
    /// rolls back only this request. For writes the typed methods don't cover; nothing else opens
    /// the DB read-write.
    pub async fn write<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel::<Result<T>>();
        let job: Job = Box::new(move |conn| match conn {
            Ok(c) => {
                let r = f(c);
                JobOutcome {
                    ok: r.is_ok(),
                    deliver: Box::new(move |commit| {
                        let _ = tx.send(commit.and(r));
                    }),
                }
            }
            Err(e) => {
                let _ = tx.send(Err(e));
                JobOutcome { ok: false, deliver: Box::new(|_| {}) }
            }
        });
        self.tx.send(StoreReq::Job(job)).await.map_err(|_| StoreError::Closed)?;
        rx.await.map_err(|_| StoreError::Closed)?
    }

    /// Run `f` on a read-only pooled connection (spawn_blocking).
    pub async fn read<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        self.ro.run(f).await
    }

    /// A new engagement row (every hunt that isn't `--resume` starts one).
    pub async fn create_engagement(&self, label: Option<String>) -> Result<i64> {
        self.write(move |c| {
            let t = now();
            c.execute("INSERT INTO engagements(label,created,last_touched,force_gen) VALUES(?1,?2,?2,0)", rusqlite::params![label, t])?;
            Ok(c.last_insert_rowid())
        })
        .await
    }

    // writes: request/response to the writer thread (oneshot reply)
    pub async fn upsert_facts(&self, eng: i64, recs: Vec<FactRecord>) -> Result<Vec<UpsertResult>> {
        self.write(move |c| recs.iter().map(|r| upsert_one(c, eng, r, &UpsertOpts::default())).collect()).await
    }

    pub async fn set_scope(&self, fact_id: i64, scope: ScopeStatus, reason: &str) -> Result<()> {
        let reason = reason.to_string();
        self.write(move |c| set_scope_tx(c, fact_id, scope, &reason)).await
    }

    /// run_id exists before parsing
    pub async fn begin_run(&self, r: RunStart) -> Result<i64> {
        self.write(move |c| {
            let tid = target_row(c, r.eng, &r.target, r.started)?;
            let argv_json = serde_json::to_string(&r.argv)?;
            let cmd = r.argv.join(" ");
            c.execute(
                "INSERT INTO runs(target_id,port,proto,rule_id,fingerprint,risk,cmd,why,status,evidence,exit_code,secs,output_path,started,mode,parser,lane_run_id,argv_json)
                 VALUES(:tid,:port,:proto,:lane,:fp,:risk,:cmd,:why,'running','',NULL,0,'',:started,:mode,:parser,:lrid,:argv)",
                named_params! {
                    ":tid": tid, ":port": r.port, ":proto": r.proto.map(<&'static str>::from), ":lane": r.lane_id, ":fp": r.fingerprint,
                    ":risk": <&'static str>::from(r.risk), ":cmd": cmd, ":why": r.why, ":started": r.started,
                    ":mode": <&'static str>::from(r.mode), ":parser": r.parser, ":lrid": (r.lane_run_id > 0).then_some(r.lane_run_id), ":argv": argv_json,
                },
            )?;
            let run_id = c.last_insert_rowid();
            if r.lane_run_id > 0 {
                c.execute("UPDATE lane_runs SET run_id=?2 WHERE id=?1", rusqlite::params![r.lane_run_id, run_id])?;
            }
            Ok(run_id)
        })
        .await
    }

    pub async fn finish_run(&self, run_id: i64, r: RunEnd) -> Result<()> {
        self.write(move |c| {
            let n = c.execute(
                "UPDATE runs SET status=:status, evidence=:ev, exit_code=:code, secs=:secs, output_path=:out WHERE id=:id",
                named_params! { ":status": <&'static str>::from(r.status), ":ev": sanitize::evidence(&r.evidence), ":code": r.exit_code, ":secs": r.secs, ":out": r.output_path, ":id": run_id },
            )?;
            if n == 0 {
                return Err(StoreError::Db(format!("no run #{}", run_id)));
            }
            Ok(())
        })
        .await
    }

    /// None = already claimed (or the (lane, primary) pair used up its `max_refires`).
    pub async fn claim_lane_run(&self, c: LaneClaim) -> Result<Option<i64>> {
        self.write(move |conn| claim_tx(conn, &c)).await
    }

    pub async fn set_lane_state(&self, id: i64, s: LaneState, reason: &str) -> Result<()> {
        let reason = reason.to_string();
        self.write(move |c| {
            let t = now();
            let state: &'static str = s.into();
            let n = match s {
                LaneState::Running => c.execute("UPDATE lane_runs SET state=?2, reason=?3, started=?4, finished=NULL, attempts=attempts+1 WHERE id=?1", rusqlite::params![id, state, reason, t])?,
                LaneState::Pending | LaneState::WaitingApproval => c.execute("UPDATE lane_runs SET state=?2, reason=?3 WHERE id=?1", rusqlite::params![id, state, reason])?,
                _ => c.execute("UPDATE lane_runs SET state=?2, reason=?3, finished=?4 WHERE id=?1", rusqlite::params![id, state, reason, t])?,
            };
            if n == 0 {
                return Err(StoreError::Db(format!("no lane run #{}", id)));
            }
            Ok(())
        })
        .await
    }

    /// None = already open
    pub async fn approval_open(&self, a: NewApproval) -> Result<Option<i64>> {
        self.write(move |c| {
            let argv = a.argv.as_ref().map(serde_json::to_string).transpose()?;
            let before = approved_before(c, &a)?.map(approved_before_note).unwrap_or_default();
            let id: Option<i64> = c
                .query_row(
                    "INSERT INTO approvals(engagement_id,kind,fact_id,lane_run_id,batch_key,summary,evidence,argv_json,state,created)
                     VALUES(:eng,:kind,:fact,:lr,:batch,:summary,:ev,:argv,'pending',:t) ON CONFLICT DO NOTHING RETURNING id",
                    named_params! {
                        ":eng": a.eng, ":kind": <&'static str>::from(a.kind), ":fact": a.fact_id, ":lr": a.lane_run_id, ":batch": a.batch_key,
                        ":summary": format!("{}{}", sanitize::clean(a.summary.as_bytes()), before), ":ev": sanitize::clean(a.evidence.as_bytes()), ":argv": argv, ":t": now(),
                    },
                    |r| r.get(0),
                )
                .optional()?;
            Ok(id)
        })
        .await
    }

    /// Decide a pending approval. Deciding an already decided row returns it unchanged.
    /// The operator's answer.
    pub async fn approval_decide(&self, id: i64, approved: bool) -> Result<ApprovalRow> {
        self.approval_close(id, if approved { ApprovalState::Approved } else { ApprovalState::Declined }).await
    }

    /// Close a pending approval. Anything but the operator's own answer closes as `Resolved`.
    pub async fn approval_close(&self, id: i64, state: ApprovalState) -> Result<ApprovalRow> {
        self.write(move |c| {
            let state: &'static str = state.into();
            c.execute("UPDATE approvals SET state=?2, decided=?3 WHERE id=?1 AND state='pending'", rusqlite::params![id, state, now()])?;
            c.query_row(&format!("{} WHERE id=?1", APPROVAL_SELECT), [id], approval_row).optional()?.ok_or_else(|| StoreError::Db(format!("no approval #{}", id)))?
        })
        .await
    }

    /// Close these pending approvals as `Resolved`, in one go.
    pub async fn approvals_resolve(&self, ids: Vec<i64>) -> Result<()> {
        self.write(move |c| {
            let state: &'static str = ApprovalState::Resolved.into();
            let t = now();
            let mut st = c.prepare_cached("UPDATE approvals SET state=?2, decided=?3 WHERE id=?1 AND state='pending'")?;
            for id in ids {
                st.execute(rusqlite::params![id, state, t])?;
            }
            Ok(())
        })
        .await
    }

    pub async fn bump_lesson(&self, l: LessonHit) -> Result<()> {
        self.write(move |c| {
            let (h, i, n) = match l.class {
                Classification::Finding => (1, 0, 0),
                Classification::Info => (0, 1, 0),
                Classification::Negative => (0, 0, 1),
                _ => return Ok(()),
            };
            c.execute(
                "INSERT INTO lessons(key,rule_id,runs,hits,infos,negs) VALUES(?1,?2,1,?3,?4,?5)
                 ON CONFLICT(key,rule_id) DO UPDATE SET runs=runs+1,hits=hits+?3,infos=infos+?4,negs=negs+?5",
                rusqlite::params![l.key, l.lane_id, h, i, n],
            )?;
            if h == 1 {
                c.execute(
                    "UPDATE lessons SET last_hit_target=?3,last_hit_evidence=?4,last_hit_ts=?5 WHERE key=?1 AND rule_id=?2",
                    rusqlite::params![l.key, l.lane_id, l.target, sanitize::evidence(&l.evidence), now()],
                )?;
            }
            Ok(())
        })
        .await
    }

    // reads: read-only connections on spawn_blocking
    pub async fn query_facts(&self, q: FactQuery) -> Result<Vec<StoredFact>> {
        self.ro.run(move |c| query_facts_on(c, &q)).await
    }

    /// The engagement's latest finished run (finding, info or negative) of this lane with this
    /// memory-skip fingerprint. Another engagement may reuse the address for another machine.
    pub async fn finished_run(&self, eng: i64, lane_id: &str, fingerprint: &str) -> Result<Option<RunRow>> {
        let (lane, fp) = (lane_id.to_string(), fingerprint.to_string());
        self.ro
            .run(move |c| {
                let row = c
                    .query_row(
                        "SELECT r.id, COALESCE(t.engagement_id,0), r.rule_id, r.fingerprint, r.status, COALESCE(r.evidence,''), COALESCE(r.started,0), COALESCE(r.output_path,'')
                         FROM runs r LEFT JOIN targets t ON t.id=r.target_id
                         WHERE r.rule_id=?1 AND r.fingerprint=?2 AND t.engagement_id=?3 AND r.status IN ('finding','info','negative') ORDER BY r.id DESC LIMIT 1",
                        rusqlite::params![lane, fp, eng],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, String>(4)?,
                                r.get::<_, String>(5)?,
                                r.get::<_, i64>(6)?,
                                r.get::<_, String>(7)?,
                            ))
                        },
                    )
                    .optional()?;
                Ok(row.map(|(id, eng, lane_id, fingerprint, status, evidence, started, output_path)| RunRow {
                    id,
                    eng,
                    lane_id,
                    fingerprint,
                    status: Classification::from_str(&status).unwrap_or(Classification::Info),
                    evidence,
                    started,
                    output_path,
                }))
            })
            .await
    }

    /// Lane runs of an engagement in any of `states` (empty = every state), oldest first.
    pub async fn lane_runs(&self, eng: i64, states: &[LaneState]) -> Result<Vec<LaneRunRow>> {
        let states: Vec<&'static str> = states.iter().map(|s| (*s).into()).collect();
        self.ro
            .run(move |c| {
                let mut sql = String::from(
                    "SELECT id, engagement_id, lane_id, instance_key, trigger_fact_id, bound_fact_ids, mode, gen, state, reason, run_id, attempts, queued, started, finished
                     FROM lane_runs WHERE engagement_id=?",
                );
                let mut params: Vec<rusqlite::types::Value> = vec![eng.into()];
                if !states.is_empty() {
                    sql.push_str(&format!(" AND state IN ({})", vec!["?"; states.len()].join(",")));
                    params.extend(states.iter().map(|s| rusqlite::types::Value::from(s.to_string())));
                }
                sql.push_str(" ORDER BY id");
                let mut st = c.prepare(&sql)?;
                let rows = st.query_map(rusqlite::params_from_iter(params), |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, Option<i64>>(10)?,
                        r.get::<_, i64>(11)?,
                        r.get::<_, i64>(12)?,
                        r.get::<_, Option<i64>>(13)?,
                        r.get::<_, Option<i64>>(14)?,
                    ))
                })?;
                let mut out = Vec::new();
                for row in rows {
                    let (id, eng, lane_id, instance_key, trigger_fact_id, bound, mode, gen, state, reason, run_id, attempts, queued, started, finished) = row?;
                    out.push(LaneRunRow {
                        id,
                        eng,
                        lane_id,
                        instance_key,
                        trigger_fact_id,
                        bound_fact_ids: serde_json::from_str(&bound).unwrap_or_default(),
                        mode: Mode::from_str(&mode).map_err(|_| StoreError::Db(format!("lane run #{}: bad mode {:?}", id, mode)))?,
                        gen,
                        state: LaneState::from_str(&state).map_err(|_| StoreError::Db(format!("lane run #{}: bad state {:?}", id, state)))?,
                        reason,
                        run_id,
                        attempts: attempts.max(0) as u32,
                        queued,
                        started,
                        finished,
                    });
                }
                Ok(out)
            })
            .await
    }

    pub async fn open_approvals(&self, eng: i64) -> Result<Vec<ApprovalRow>> {
        self.ro
            .run(move |c| {
                let mut st = c.prepare(&format!("{} WHERE engagement_id=?1 AND state='pending' ORDER BY id", APPROVAL_SELECT))?;
                let rows = st.query_map([eng], approval_row)?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r??);
                }
                Ok(out)
            })
            .await
    }
}

// ---------------------------------------------------------------------------------------------
// The writer thread
// ---------------------------------------------------------------------------------------------

fn writer_loop(conn: Connection, mut rx: mpsc::Receiver<StoreReq>) {
    while let Some(first) = rx.blocking_recv() {
        let mut batch = vec![first];
        while batch.len() < MAX_BATCH {
            match rx.try_recv() {
                Ok(r) => batch.push(r),
                Err(_) => break,
            }
        }
        if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE") {
            let err = StoreError::from(e);
            for StoreReq::Job(job) in batch {
                let _ = job(Err(err.clone()));
            }
            continue;
        }
        let mut deliveries = Vec::with_capacity(batch.len());
        for StoreReq::Job(job) in batch {
            if let Err(e) = conn.execute_batch("SAVEPOINT req") {
                let _ = job(Err(StoreError::from(e)));
                continue;
            }
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(Ok(&conn)))) {
                Ok(out) => {
                    let sql = if out.ok { "RELEASE req" } else { "ROLLBACK TO req; RELEASE req" };
                    if let Err(e) = conn.execute_batch(sql) {
                        tracing::error!(error = %e, "store savepoint");
                    }
                    deliveries.push(out.deliver);
                }
                Err(_) => {
                    // the job's reply channel was dropped while unwinding: its caller sees `Closed`
                    tracing::error!("a store request panicked; it was rolled back");
                    let _ = conn.execute_batch("ROLLBACK TO req; RELEASE req");
                }
            }
        }
        let commit = conn.execute_batch("COMMIT").map_err(StoreError::from);
        if commit.is_err() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        for d in deliveries {
            d(commit.clone());
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Upsert
// ---------------------------------------------------------------------------------------------

/// Extra inputs of one upsert beyond the record, used by the migration.
#[derive(Clone, Debug, Default)]
pub(crate) struct UpsertOpts {
    /// `facts.scope_reason` for a new fact.
    pub scope_reason: String,
    /// `facts.port` for a kind without a port field (a legacy credential's port).
    pub port: Option<u16>,
    /// Metadata stored under `attrs._legacy`.
    pub legacy: Option<Value>,
}

/// Merge one record into the store. Scope is written only for a new fact; an existing fact keeps
/// its scope (only `set_scope` changes it). A fact left over from before its engagement was reopened
/// ([`RECALLED`]) is replaced under the same id, old attributes under `attrs._prev`, and returns `New`.
pub(crate) fn upsert_one(c: &Connection, eng: i64, rec: &FactRecord, opts: &UpsertOpts) -> Result<UpsertResult> {
    let mut fact = rec.fact.clone();
    fact.canonicalize();
    if let Fact::User(u) = &mut fact {
        map_netbios(c, eng, u)?;
    }
    let kind = fact.kind();
    let kind_s: &'static str = kind.into();
    let identity = fact.identity();
    let subject = fact.subject().to_string();
    let port = fact.port().or(opts.port);
    let rank = merge::rank(&rec.prov.parser);
    let mut attrs = fact.to_attrs();
    if let (Some(m), Some(l)) = (attrs.as_object_mut(), opts.legacy.as_ref()) {
        m.insert("_legacy".into(), l.clone());
    }
    let ts = if rec.prov.ts > 0 { rec.prov.ts } else { now() };
    let mut stamped = attrs.clone();
    merge::stamp(&mut stamped, rec.confidence, rank);
    let hash = merge::attrs_hash(&stamped);
    let scope: &'static str = rec.scope.into();
    let inserted: Option<i64> = c
        .query_row(
            "INSERT INTO facts(engagement_id,kind,identity,attrs,attrs_hash,subject,port,confidence,depth,scope,
                               scope_reason,source_lane,source_parser,source_tool,run_id,evidence,first_seen,last_seen)
             VALUES(:eng,:kind,:identity,:attrs,:hash,:subject,:port,:conf,:depth,:scope,
                    :reason,:lane,:parser,:tool,:run_id,:evidence,:ts,:ts)
             ON CONFLICT(engagement_id,kind,identity) DO NOTHING
             RETURNING id",
            named_params! {
                ":eng": eng, ":kind": kind_s, ":identity": identity, ":attrs": merge::canonical_json(&stamped), ":hash": hash,
                ":subject": subject, ":port": port, ":conf": rec.confidence.as_i64(), ":depth": rec.depth, ":scope": scope,
                ":reason": opts.scope_reason, ":lane": rec.prov.lane_id, ":parser": rec.prov.parser, ":tool": rec.prov.tool,
                ":run_id": rec.prov.run_id, ":evidence": sanitize::evidence(&rec.prov.evidence), ":ts": ts,
            },
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = inserted {
        after_write(c, eng, &fact, rec.scope, &opts.scope_reason, ts, true)?;
        return Ok(UpsertResult { fact_id: id, novelty: Novelty::New, scope: rec.scope, depth: rec.depth });
    }

    let (id, old_s, old_hash, old_conf, old_depth, old_scope, old_reason, old_seen): (i64, String, String, i64, i64, String, String, i64) = c.query_row(
        "SELECT id, attrs, attrs_hash, confidence, depth, scope, scope_reason, last_seen FROM facts WHERE engagement_id=:eng AND kind=:kind AND identity=:identity",
        named_params! { ":eng": eng, ":kind": kind_s, ":identity": identity },
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
    )?;
    let old: Value = serde_json::from_str(&old_s)?;
    if is_recalled(&old_reason) {
        let fresh = merge::seen_again(kind, &old, &stamped, old_seen);
        c.execute(
            "UPDATE facts SET attrs=:attrs, attrs_hash=:hash, port=:port, confidence=:conf, depth=:depth, scope=:scope, scope_reason=:reason, source_lane=:lane,
                    source_parser=:parser, source_tool=:tool, run_id=:run_id, evidence=:evidence, last_seen=MAX(last_seen,:ts) WHERE id=:id",
            named_params! {
                ":attrs": merge::canonical_json(&fresh), ":hash": merge::attrs_hash(&fresh), ":port": port, ":conf": rec.confidence.as_i64(), ":depth": rec.depth, ":scope": scope,
                ":reason": opts.scope_reason, ":lane": rec.prov.lane_id, ":parser": rec.prov.parser, ":tool": rec.prov.tool, ":run_id": rec.prov.run_id,
                ":evidence": sanitize::evidence(&rec.prov.evidence), ":ts": ts, ":id": id,
            },
        )?;
        after_write(c, eng, &fact, rec.scope, &opts.scope_reason, ts, true)?;
        return Ok(UpsertResult { fact_id: id, novelty: Novelty::New, scope: rec.scope, depth: rec.depth });
    }
    let merged = merge::merge(kind, &old, &attrs, rec.confidence, rank);
    let merged = match merge::normalize(kind, &merged) {
        Some(m) => m,
        None => {
            tracing::warn!(kind = kind_s, identity = %identity, "merged attrs no longer fit the kind; keeping the stored fact");
            old.clone()
        }
    };
    let new_hash = merge::attrs_hash(&merged);
    let conf = Confidence::from_i64(old_conf).max(rec.confidence);
    let depth = (old_depth.clamp(0, u16::MAX as i64) as u16).min(rec.depth);
    let scope = ScopeStatus::from_str(&old_scope).unwrap_or(ScopeStatus::PendingApproval);
    let attrs_changed = new_hash != old_hash;
    if attrs_changed || merge::meta_of(&merged) != merge::meta_of(&old) || merged.get(merge::SRC_KEY) != old.get(merge::SRC_KEY) {
        c.execute(
            "UPDATE facts SET attrs=:attrs, attrs_hash=:hash, confidence=:conf, depth=:depth, last_seen=MAX(last_seen,:ts) WHERE id=:id",
            named_params! { ":attrs": merge::canonical_json(&merged), ":hash": new_hash, ":conf": conf.as_i64(), ":depth": depth, ":ts": ts, ":id": id },
        )?;
    } else {
        c.execute(
            "UPDATE facts SET confidence=:conf, depth=:depth, last_seen=MAX(last_seen,:ts) WHERE id=:id",
            named_params! { ":conf": conf.as_i64(), ":depth": depth, ":ts": ts, ":id": id },
        )?;
    }
    let novelty = if attrs_changed { Novelty::Changed { fields: merge::changed_fields(kind, &old, &merged) } } else { Novelty::Unchanged };
    if attrs_changed {
        let merged_fact = Fact::from_row(kind, &merged).map_err(|e| StoreError::Db(e.to_string()))?;
        after_write(c, eng, &merged_fact, scope, "", ts, false)?;
    }
    Ok(UpsertResult { fact_id: id, novelty, scope, depth })
}

/// Side effects of a write: a new `host` fact mirrors into its `targets` row, and a
/// `domain_info` re-keys users filed under its NetBIOS name.
fn after_write(c: &Connection, eng: i64, fact: &Fact, scope: ScopeStatus, reason: &str, ts: i64, new: bool) -> Result<()> {
    match fact {
        Fact::Host(h) if new => {
            let s: &'static str = scope.into();
            c.execute(
                "INSERT INTO targets(engagement_id,host,first_seen,last_seen,scope,scope_evidence) VALUES(?1,?2,?3,?3,?4,?5)
                 ON CONFLICT(engagement_id,host) DO UPDATE SET scope=excluded.scope, scope_evidence=excluded.scope_evidence,
                 last_seen=MAX(COALESCE(last_seen,0),excluded.last_seen)",
                rusqlite::params![eng, h.ip.to_string(), ts, s, reason],
            )?;
        }
        Fact::DomainInfo(d) => {
            if let Some(nb) = d.netbios.as_deref().filter(|n| !n.trim().is_empty()) {
                // a bare NetBIOS-only DomainInfo never pulls users off a DNS name
                let target = dns_for_netbios(c, eng, nb)?.unwrap_or_else(|| d.dns_name.clone());
                rekey_users(c, eng, nb, &target)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// A user filed under a NetBIOS domain is filed under the DNS name when a `DomainInfo` maps it.
fn map_netbios(c: &Connection, eng: i64, u: &mut User) -> Result<()> {
    let Some(d) = u.domain.as_deref().filter(|d| !d.contains('.') && !d.is_empty()) else { return Ok(()) };
    if let Some(dns) = dns_for_netbios(c, eng, d)? {
        u.domain = Some(dns);
    }
    Ok(())
}

/// The domain a NetBIOS name maps to: the `DomainInfo` whose `netbios` it is, preferring a dotted
/// `dns_name` over a bare one. nxc on a Samba box emits `dns_name: "ironclad"`; once LDAP, NTLM or
/// enum4linux report `ironclad.htb` for the same NetBIOS name, that one wins.
fn dns_for_netbios(c: &Connection, eng: i64, netbios: &str) -> Result<Option<String>> {
    Ok(c.query_row(
        "SELECT identity FROM facts WHERE engagement_id=?1 AND kind='domain_info' AND lower(json_extract(attrs,'$.netbios'))=lower(?2)
         ORDER BY instr(identity,'.')=0, id LIMIT 1",
        rusqlite::params![eng, netbios],
        |r| r.get(0),
    )
    .optional()?)
}

/// Re-key users whose domain is `netbios` to `dns_name`. A user that already exists under the DNS
/// name absorbs the NetBIOS one (merged, then the NetBIOS row is deleted).
fn rekey_users(c: &Connection, eng: i64, netbios: &str, dns_name: &str) -> Result<()> {
    let rows: Vec<(i64, String, i64)> = {
        let mut st = c.prepare("SELECT id, attrs, confidence FROM facts WHERE engagement_id=?1 AND kind='user' AND lower(json_extract(attrs,'$.domain'))=lower(?2)")?;
        let it = st.query_map(rusqlite::params![eng, netbios], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        it.collect::<rusqlite::Result<_>>()?
    };
    for (id, attrs_s, conf) in rows {
        let mut attrs: Value = serde_json::from_str(&attrs_s)?;
        attrs["domain"] = Value::String(dns_name.to_string());
        let Ok(fact) = Fact::from_row(FactKind::User, &attrs) else { continue };
        let identity = fact.identity();
        let subject = fact.subject().to_string();
        let existing: Option<(i64, String)> = c
            .query_row("SELECT id, attrs FROM facts WHERE engagement_id=?1 AND kind='user' AND identity=?2 AND id<>?3", rusqlite::params![eng, identity, id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        match existing {
            None => {
                c.execute(
                    "UPDATE facts SET identity=?2, subject=?3, attrs=?4, attrs_hash=?5 WHERE id=?1",
                    rusqlite::params![id, identity, subject, merge::canonical_json(&attrs), merge::attrs_hash(&attrs)],
                )?;
            }
            Some((keep, keep_attrs)) => {
                let keep_attrs: Value = serde_json::from_str(&keep_attrs)?;
                let incoming = strip_meta(&attrs);
                let merged = merge::merge(FactKind::User, &keep_attrs, &incoming, Confidence::from_i64(conf), 0);
                let merged = merge::normalize(FactKind::User, &merged).unwrap_or(keep_attrs);
                c.execute("UPDATE facts SET attrs=?2, attrs_hash=?3 WHERE id=?1", rusqlite::params![keep, merge::canonical_json(&merged), merge::attrs_hash(&merged)])?;
                // references follow the surviving fact; a pending approval that would then
                // duplicate one on `keep` keeps the NetBIOS-filed fact alive instead
                c.execute("UPDATE lane_runs SET trigger_fact_id=?2 WHERE trigger_fact_id=?1", rusqlite::params![id, keep])?;
                c.execute("UPDATE OR IGNORE approvals SET fact_id=?2 WHERE fact_id=?1", rusqlite::params![id, keep])?;
                let still: i64 = c.query_row("SELECT COUNT(*) FROM approvals WHERE fact_id=?1", [id], |r| r.get(0))?;
                if still == 0 {
                    c.execute("DELETE FROM facts WHERE id=?1", [id])?;
                }
            }
        }
    }
    Ok(())
}

fn strip_meta(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.iter().filter(|(k, _)| !merge::is_meta(k)).map(|(k, v)| (k.clone(), v.clone())).collect()),
        other => other.clone(),
    }
}

/// `set_scope` on the writer: the fact, and for a `host` fact its mirrored `targets` row.
pub(crate) fn set_scope_tx(c: &Connection, fact_id: i64, scope: ScopeStatus, reason: &str) -> Result<()> {
    let s: &'static str = scope.into();
    let row: Option<(i64, String, String)> = c
        .query_row("UPDATE facts SET scope=?2, scope_reason=?3 WHERE id=?1 RETURNING engagement_id, kind, identity", rusqlite::params![fact_id, s, reason], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((eng, kind, identity)) = row else { return Err(StoreError::Db(format!("no fact #{}", fact_id))) };
    if kind == "host" {
        c.execute("UPDATE targets SET scope=?3, scope_evidence=?4 WHERE engagement_id=?1 AND host=?2", rusqlite::params![eng, identity, s, reason])?;
    }
    Ok(())
}

/// The `targets` row for (engagement, host), created on first use with the host fact's scope.
fn target_row(c: &Connection, eng: i64, host: &str, ts: i64) -> Result<i64> {
    let host = match host.trim().parse::<std::net::IpAddr>() {
        Ok(a) => a.to_canonical().to_string(),
        Err(_) => host.trim().to_string(),
    };
    let ts = if ts > 0 { ts } else { now() };
    c.execute(
        "INSERT INTO targets(engagement_id,host,first_seen,last_seen,scope)
         VALUES(?1,?2,?3,?3,COALESCE((SELECT scope FROM facts WHERE engagement_id=?1 AND kind='host' AND identity=?2),'pending_approval'))
         ON CONFLICT(engagement_id,host) DO UPDATE SET last_seen=MAX(COALESCE(last_seen,0),excluded.last_seen)",
        rusqlite::params![eng, host, ts],
    )?;
    Ok(c.query_row("SELECT id FROM targets WHERE engagement_id=?1 AND host=?2", rusqlite::params![eng, host], |r| r.get(0))?)
}

fn claim_tx(c: &Connection, cl: &LaneClaim) -> Result<Option<i64>> {
    let mode: &'static str = cl.mode.into();
    let gen: i64 = c.query_row("SELECT COALESCE((SELECT force_gen FROM engagements WHERE id=?1),0)", [cl.eng], |r| r.get(0))?;
    let used: i64 = c.query_row(
        "SELECT COUNT(*) FROM lane_runs WHERE engagement_id=?1 AND lane_id=?2 AND primary_identity=?3 AND mode=?4 AND gen=?5",
        rusqlite::params![cl.eng, cl.lane_id, cl.primary, mode, gen],
        |r| r.get(0),
    )?;
    // the first instance plus `max_refires` refires per (lane, primary), where `primary` is the
    // instance key without its `#key_attrs` hash
    if used > cl.max_refires as i64 {
        return Ok(None);
    }
    // in a reopened engagement everything may run again, except what the operator declined
    if declined_before(c, cl, gen)? {
        c.execute(
            "INSERT INTO lane_runs(engagement_id,lane_id,instance_key,primary_identity,trigger_fact_id,bound_fact_ids,mode,gen,state,reason,queued,finished)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'declined','declined in an earlier run',?9,?9)
             ON CONFLICT(engagement_id,lane_id,instance_key,mode,gen) DO NOTHING",
            rusqlite::params![cl.eng, cl.lane_id, cl.instance_key, cl.primary, cl.trigger_fact_id, serde_json::to_string(&cl.bound_fact_ids)?, mode, gen, now()],
        )?;
        return Ok(None);
    }
    let id: Option<i64> = c
        .query_row(
            "INSERT INTO lane_runs(engagement_id,lane_id,instance_key,primary_identity,trigger_fact_id,bound_fact_ids,mode,gen,state,queued)
             VALUES(:eng,:lane,:key,:primary,:trig,:bound,:mode,:gen,'pending',:t)
             ON CONFLICT(engagement_id,lane_id,instance_key,mode,gen) DO NOTHING RETURNING id",
            named_params! {
                ":eng": cl.eng, ":lane": cl.lane_id, ":key": cl.instance_key, ":primary": cl.primary, ":trig": cl.trigger_fact_id,
                ":bound": serde_json::to_string(&cl.bound_fact_ids)?, ":mode": mode, ":gen": gen, ":t": now(),
            },
            |r| r.get(0),
        )
        .optional()?;
    Ok(id)
}

/// The `meta` key holding the `force_gen` at which an engagement was last reopened.
pub fn recall_gen_key(eng: i64) -> String {
    format!("recall_gen:{}", eng)
}

/// Is `gen` the generation this engagement was reopened at? (`--force` afterwards is a new one, and
/// an engagement that was never reopened has none, so `--resume` and `--force` are untouched.)
fn is_recall_gen(c: &Connection, eng: i64, gen: i64) -> Result<bool> {
    Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key=?1 AND value=?2)", rusqlite::params![recall_gen_key(eng), gen.to_string()], |r| r.get(0))?)
}

/// Did the operator decline this very instance (any mode) the last time it was asked about, in a
/// run before the engagement was reopened? A declined *fix* is not a declined lane.
fn declined_before(c: &Connection, cl: &LaneClaim, gen: i64) -> Result<bool> {
    if !is_recall_gen(c, cl.eng, gen)? {
        return Ok(false);
    }
    let last: Option<(i64, String)> = c
        .query_row(
            "SELECT id, state FROM lane_runs WHERE engagement_id=?1 AND lane_id=?2 AND instance_key=?3 AND gen<?4 ORDER BY id DESC LIMIT 1",
            rusqlite::params![cl.eng, cl.lane_id, cl.instance_key, gen],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((id, state)) = last else { return Ok(false) };
    if state != <&'static str>::from(LaneState::Declined) {
        return Ok(false);
    }
    Ok(c.query_row("SELECT NOT EXISTS(SELECT 1 FROM approvals WHERE lane_run_id=?1 AND kind=?2)", rusqlite::params![id, <&'static str>::from(ApprovalKind::Fix)], |r| r.get(0))?)
}

/// When the operator approved the same thing before the engagement was reopened: the same lane
/// instance, the same cap, or the same fact. The new row says so; it is still a new question.
fn approved_before(c: &Connection, a: &NewApproval) -> Result<Option<i64>> {
    let gen: i64 = c.query_row("SELECT COALESCE((SELECT force_gen FROM engagements WHERE id=?1),0)", [a.eng], |r| r.get(0))?;
    if !is_recall_gen(c, a.eng, gen)? {
        return Ok(None);
    }
    let kind: &'static str = a.kind.into();
    let was = "a.state IN ('approved','superseded') AND a.decided IS NOT NULL";
    let at = match a.lane_run_id {
        Some(lr) => c
            .query_row(
                &format!(
                    "SELECT MAX(a.decided) FROM approvals a JOIN lane_runs o ON o.id=a.lane_run_id JOIN lane_runs n ON n.id=?2
                     WHERE a.engagement_id=?1 AND a.kind=?3 AND {was} AND o.gen<n.gen AND o.lane_id=n.lane_id AND o.instance_key=n.instance_key"
                ),
                rusqlite::params![a.eng, lr, kind],
                |r| r.get(0),
            )
            .optional()?
            .flatten(),
        None => c
            .query_row(
                &format!("SELECT MAX(a.decided) FROM approvals a WHERE a.engagement_id=?1 AND a.kind=?2 AND {was} AND a.lane_run_id IS NULL AND a.batch_key IS ?3 AND a.fact_id IS ?4"),
                rusqlite::params![a.eng, kind, a.batch_key, a.fact_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten(),
    };
    Ok(at)
}

/// What a re-asked approval adds to its line.
pub fn approved_before_note(at: i64) -> String {
    format!(" · approved before, on {}", crate::ui::fmt_ts(at))
}

const APPROVAL_SELECT: &str = "SELECT id, engagement_id, kind, fact_id, lane_run_id, batch_key, summary, evidence, argv_json, state, created, decided FROM approvals";

fn approval_row(r: &rusqlite::Row) -> rusqlite::Result<Result<ApprovalRow>> {
    let id: i64 = r.get(0)?;
    let kind: String = r.get(2)?;
    let state: String = r.get(9)?;
    let argv: Option<String> = r.get(8)?;
    let built = (|| -> Result<ApprovalRow> {
        Ok(ApprovalRow {
            id,
            eng: r.get(1)?,
            kind: ApprovalKind::from_str(&kind).map_err(|_| StoreError::Db(format!("approval #{}: bad kind {:?}", id, kind)))?,
            fact_id: r.get(3)?,
            lane_run_id: r.get(4)?,
            batch_key: r.get(5)?,
            summary: r.get(6)?,
            evidence: r.get(7)?,
            argv: argv.map(|a| serde_json::from_str(&a)).transpose()?,
            state: ApprovalState::from_str(&state).map_err(|_| StoreError::Db(format!("approval #{}: bad state {:?}", id, state)))?,
            created: r.get(10)?,
            decided: r.get(11)?,
        })
    })();
    Ok(built)
}

/// `query_facts` on any connection (the read pool, or the writer inside a job).
pub(crate) fn query_facts_on(c: &Connection, q: &FactQuery) -> Result<Vec<StoredFact>> {
    let mut sql = String::from(
        "SELECT id, engagement_id, kind, attrs, confidence, depth, scope, scope_reason, source_lane, source_parser, source_tool, run_id, evidence, first_seen, last_seen
         FROM facts WHERE engagement_id=?",
    );
    let mut params: Vec<rusqlite::types::Value> = vec![q.eng.into()];
    if !q.kinds.is_empty() {
        sql.push_str(&format!(" AND kind IN ({})", vec!["?"; q.kinds.len()].join(",")));
        params.extend(q.kinds.iter().map(|k| rusqlite::types::Value::from(<&'static str>::from(*k).to_string())));
    }
    if let Some(s) = &q.subject {
        sql.push_str(" AND subject=?");
        params.push(subject_key(s).into());
    }
    if !q.scopes.is_empty() {
        sql.push_str(&format!(" AND scope IN ({})", vec!["?"; q.scopes.len()].join(",")));
        params.extend(q.scopes.iter().map(|s| rusqlite::types::Value::from(<&'static str>::from(*s).to_string())));
    }
    if let Some(after) = q.after_id {
        sql.push_str(" AND id>?");
        params.push(after.into());
    }
    if !q.recalled {
        sql.push_str(&format!(" AND substr(scope_reason,1,{})<>'{}'", RECALLED.len(), RECALLED));
    }
    sql.push_str(" ORDER BY id");
    if let Some(limit) = q.limit {
        sql.push_str(" LIMIT ?");
        params.push(i64::from(limit).into());
    }
    let mut st = c.prepare(&sql)?;
    let rows = st.query_map(rusqlite::params_from_iter(params), |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, String>(8)?,
            r.get::<_, String>(9)?,
            r.get::<_, String>(10)?,
            r.get::<_, Option<i64>>(11)?,
            r.get::<_, String>(12)?,
            r.get::<_, i64>(13)?,
            r.get::<_, i64>(14)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, eng, kind, attrs, conf, depth, scope, scope_reason, lane_id, parser, tool, run_id, evidence, first_seen, last_seen) = row?;
        let parsed = FactKind::from_str(&kind).ok().and_then(|k| serde_json::from_str::<Value>(&attrs).ok().and_then(|a| Fact::from_row(k, &a).ok()));
        let Some(fact) = parsed else {
            tracing::warn!(id, kind = %kind, "skipping a fact row that does not parse");
            continue;
        };
        out.push(StoredFact {
            id,
            eng,
            rec: FactRecord {
                fact,
                prov: Provenance { lane_id, parser, tool, run_id, evidence, ts: first_seen },
                confidence: Confidence::from_i64(conf),
                depth: depth.clamp(0, u16::MAX as i64) as u16,
                scope: ScopeStatus::from_str(&scope).unwrap_or(ScopeStatus::PendingApproval),
            },
            scope_reason,
            first_seen,
            last_seen,
        });
    }
    Ok(out)
}

/// The `facts.subject` column value of a subject (canonical, like the writer stores it).
fn subject_key(s: &Subject) -> String {
    match s {
        Subject::Ip(a) => Subject::Ip(a.to_canonical()).to_string(),
        other => other.to_string(),
    }
}

/// A fact as stored: the record plus its row id and bookkeeping.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredFact {
    pub id: i64,
    pub eng: i64,
    pub rec: FactRecord,
    /// which `classify()` step decided the scope
    pub scope_reason: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// `scope_reason` prefix of a fact an earlier run left behind when its engagement was reopened:
/// `recalled:<old scope>:<old reason>`. Such a fact is data, not evidence: its scope never stays
/// `in_scope`, the engine does not load it, and the next observation of it counts as new.
pub const RECALLED: &str = "recalled:";

/// The same for a fact the reopened hunt may look at again: an address, an open port or a host name
/// (`recalled_lead:<old scope>:<old reason>`). The engine loads it, but nothing fires on it until
/// this run's own scope puts it in scope or the operator approves it (`ScopeEngine::reclassify`).
pub const RECALLED_LEAD: &str = "recalled_lead:";

/// Is this `scope_reason` one of the two markers above?
pub fn is_recalled(scope_reason: &str) -> bool {
    scope_reason.starts_with(RECALLED) || scope_reason.starts_with(RECALLED_LEAD)
}

/// The scope and reason a recalled fact had when its engagement was reopened.
pub fn recalled_from(scope_reason: &str) -> Option<(ScopeStatus, &str)> {
    let rest = scope_reason.strip_prefix(RECALLED).or_else(|| scope_reason.strip_prefix(RECALLED_LEAD))?;
    let (scope, reason) = rest.split_once(':').unwrap_or((rest, ""));
    Some((ScopeStatus::from_str(scope).ok()?, reason))
}

impl StoredFact {
    /// Known only from a run before the engagement was reopened.
    pub fn recalled(&self) -> bool {
        is_recalled(&self.scope_reason)
    }

    /// In scope now, or when its engagement was last reopened: an asset of the engagement.
    pub fn in_scope_or_was(&self) -> bool {
        self.rec.scope == ScopeStatus::InScope || matches!(recalled_from(&self.scope_reason), Some((ScopeStatus::InScope, _)))
    }
}

/// Filter for `query_facts`. Empty `kinds`/`scopes` mean "any".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactQuery {
    pub eng: i64,
    pub kinds: Vec<FactKind>,
    pub subject: Option<Subject>,
    pub scopes: Vec<ScopeStatus>,
    /// only facts with `id > after_id` (resume, incremental reads)
    pub after_id: Option<i64>,
    pub limit: Option<u32>,
    /// also the facts only an earlier run saw ([`RECALLED`]). Off by default, so the engine
    /// never takes them for evidence; the outputs, the graph and the commands turn it on.
    pub recalled: bool,
}

/// The columns of a `runs` row known before the process starts: the usual shape plus
/// `mode`, `parser`, `lane_run_id`, `argv_json`. `rule_id` holds the lane id.
#[derive(Clone, Debug, PartialEq)]
pub struct RunStart {
    pub eng: i64,
    /// the subject IP or name; the store maps it to `targets.id`
    pub target: String,
    pub port: Option<u16>,
    pub proto: Option<Proto>,
    pub lane_id: String,
    pub lane_run_id: i64,
    /// memory-skip key (`Service.fingerprint`, or the trigger identity)
    pub fingerprint: String,
    pub risk: Risk,
    pub mode: Mode,
    pub parser: String,
    pub why: String,
    /// the exact argv, stored as `argv_json` for the report and reproduction
    pub argv: Vec<String>,
    pub started: i64,
}

/// The columns of a `runs` row known after the process ends.
#[derive(Clone, Debug, PartialEq)]
pub struct RunEnd {
    pub status: Classification,
    pub evidence: String,
    pub exit_code: Option<i32>,
    pub secs: f64,
    /// the lane directory
    pub output_path: String,
}

/// A finished run, for memory-skip.
#[derive(Clone, Debug, PartialEq)]
pub struct RunRow {
    pub id: i64,
    pub eng: i64,
    pub lane_id: String,
    pub fingerprint: String,
    pub status: Classification,
    pub evidence: String,
    pub started: i64,
    pub output_path: String,
}

/// One trigger-engine claim. The store inserts the `lane_runs` row at the current `force_gen`;
/// an existing row means no new instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneClaim {
    pub eng: i64,
    pub lane_id: String,
    /// primary identity [#key_attrs hash] [|sorted bound identities] [|each=element]
    pub instance_key: String,
    /// The instance key minus its `#key_attrs` hash. `max_refires` counts rows per (lane, primary), so
    /// only a refined `key_attrs` value is a refire; another binding or `for_each` element is another
    /// instance with its own count.
    pub primary: String,
    pub trigger_fact_id: i64,
    pub bound_fact_ids: Vec<i64>,
    pub mode: Mode,
    pub max_refires: u8,
}

/// A `lane_runs` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneRunRow {
    pub id: i64,
    pub eng: i64,
    pub lane_id: String,
    pub instance_key: String,
    pub trigger_fact_id: i64,
    pub bound_fact_ids: Vec<i64>,
    pub mode: Mode,
    pub gen: i64,
    pub state: LaneState,
    pub reason: String,
    pub run_id: Option<i64>,
    pub attempts: u32,
    pub queued: i64,
    pub started: Option<i64>,
    pub finished: Option<i64>,
}

/// A new `approvals` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewApproval {
    pub eng: i64,
    pub kind: ApprovalKind,
    pub fact_id: Option<i64>,
    pub lane_run_id: Option<i64>,
    /// cap approvals: "hostname-cap", …
    pub batch_key: Option<String>,
    pub summary: String,
    pub evidence: String,
    /// exact command, for fix/llm/lane approvals
    pub argv: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumString, strum::IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum ApprovalState {
    Pending,
    Approved,
    Declined,
    /// evidence answered the question, not a person: never replayed as an approval
    Resolved,
    /// an answer or a question from before the engagement was reopened: kept as history, it
    /// neither counts nor waits; `decided` is set when it had been approved
    Superseded,
}

/// An `approvals` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRow {
    pub id: i64,
    pub eng: i64,
    pub kind: ApprovalKind,
    pub fact_id: Option<i64>,
    pub lane_run_id: Option<i64>,
    pub batch_key: Option<String>,
    pub summary: String,
    pub evidence: String,
    pub argv: Option<Vec<String>>,
    pub state: ApprovalState,
    pub created: i64,
    pub decided: Option<i64>,
}

/// One lesson update: key `"{trigger_kind}|{discriminator}"`, counted per lane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LessonHit {
    pub key: String,
    pub lane_id: String,
    pub class: Classification,
    /// `last_hit_target`
    pub target: String,
    /// `last_hit_evidence`
    pub evidence: String,
}

#[cfg(test)]
mod tests {
    use super::super::model::*;
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::IpAddr;

    fn tmp() -> (tempfile::TempDir, StoreHandle) {
        let d = tempfile::tempdir().unwrap();
        let s = StoreHandle::open(&d.path().join("beskar-v2.db")).unwrap();
        (d, s)
    }

    fn ip() -> IpAddr {
        "10.129.100.177".parse().unwrap()
    }

    fn rec(fact: Fact, parser: &str, confidence: Confidence, scope: ScopeStatus) -> FactRecord {
        FactRecord {
            fact,
            prov: Provenance { lane_id: "svc-version".into(), parser: parser.into(), tool: "nmap".into(), run_id: None, evidence: "22/tcp open ssh".into(), ts: 1_700_000_000 },
            confidence,
            depth: 2,
            scope,
        }
    }

    fn service(addr: IpAddr, product: &str, version: &str, cpe: &[&str]) -> Fact {
        Fact::Service(Service {
            ip: addr,
            port: 22,
            proto: Proto::Tcp,
            canon: "ssh".into(),
            name: "ssh".into(),
            product: product.into(),
            version: version.into(),
            extra: String::new(),
            tunnel: String::new(),
            cpe: cpe.iter().map(|s| s.to_string()).collect(),
            scripts: BTreeMap::new(),
            fingerprint: String::new(),
        })
    }

    #[tokio::test]
    async fn novelty_on_refinement() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(Some("t".into())).await.unwrap();
        let first = s.upsert_facts(eng, vec![rec(service(ip(), "OpenSSH", "", &[]), "nerva_json", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap();
        assert_eq!(first[0].novelty, Novelty::New);
        assert_eq!(first[0].scope, ScopeStatus::InScope);
        let id = first[0].fact_id;

        let again = s.upsert_facts(eng, vec![rec(service(ip(), "OpenSSH", "", &[]), "nerva_json", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap();
        assert_eq!(again[0], UpsertResult { fact_id: id, novelty: Novelty::Unchanged, scope: ScopeStatus::InScope, depth: 2 });

        // nmap -sV refines nerva's service: Changed, with the fields that changed
        let mut better = rec(service(ip(), "OpenSSH", "9.6p1 Ubuntu 3ubuntu13", &["cpe:/a:openbsd:openssh:9.6p1"]), "nmap_xml", Confidence::Observed, ScopeStatus::OutOfScope);
        better.depth = 1;
        let refined = s.upsert_facts(eng, vec![better]).await.unwrap();
        assert_eq!(refined[0].fact_id, id);
        assert_eq!(refined[0].novelty, Novelty::Changed { fields: vec!["version", "cpe"] });
        assert_eq!(refined[0].scope, ScopeStatus::InScope, "an upsert never re-scopes a stored fact");
        assert_eq!(refined[0].depth, 1, "depth is the minimum");

        // a lower-rank guess after that changes nothing, and empty values never overwrite
        let guess = s.upsert_facts(eng, vec![rec(service(ip(), "Dropbear", "", &[]), "naabu_jsonl", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap();
        assert_eq!(guess[0].novelty, Novelty::Unchanged);

        let got = s.query_facts(FactQuery { eng, ..FactQuery::default() }).await.unwrap();
        assert_eq!(got.len(), 1);
        let Fact::Service(svc) = &got[0].rec.fact else { panic!() };
        assert_eq!((svc.product.as_str(), svc.version.as_str()), ("OpenSSH", "9.6p1 Ubuntu 3ubuntu13"));
        assert_eq!(got[0].rec.prov.parser, "nerva_json", "provenance columns keep the first sighting");
        assert_eq!(got[0].rec.depth, 1);
        let (attrs, hash): (String, String) = s.read(move |c| Ok(c.query_row("SELECT attrs, attrs_hash FROM facts WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?)).await.unwrap();
        let attrs: Value = serde_json::from_str(&attrs).unwrap();
        assert_eq!(attrs["_src"]["version"], serde_json::json!([2, 30]));
        assert_eq!(attrs["_src"]["product"], serde_json::json!([2, 20]));
        assert_eq!(hash, merge::attrs_hash(&attrs));
    }

    #[tokio::test]
    async fn one_fact_per_identity_across_parsers_and_canonical_attrs() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(None).await.unwrap();
        let mapped: IpAddr = "::ffff:10.129.100.177".parse().unwrap();
        let a = s.upsert_facts(eng, vec![rec(service(mapped, "OpenSSH", "", &[]), "nerva_json", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap();
        let b = s.upsert_facts(eng, vec![rec(service(ip(), "OpenSSH", "9.6", &[]), "nmap_xml", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap();
        assert_eq!(a[0].fact_id, b[0].fact_id);
        let host = |n: &str| Fact::Hostname(Hostname { fqdn: n.into(), via: BTreeSet::from([HostnameSource::Redirect]) });
        let c = s.upsert_facts(eng, vec![rec(host("BOX.HTB."), "httpx_jsonl", Confidence::Observed, ScopeStatus::InScope), rec(host("box.htb"), "tlsx_jsonl", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap();
        assert_eq!(c[0].fact_id, c[1].fact_id);
        assert_eq!(c[1].novelty, Novelty::Unchanged);
        let facts = s.query_facts(FactQuery { eng, kinds: vec![FactKind::Hostname, FactKind::Service], ..FactQuery::default() }).await.unwrap();
        assert_eq!(facts.len(), 2);
        let Fact::Service(svc) = &facts[0].rec.fact else { panic!() };
        assert_eq!(svc.ip, ip(), "stored attrs are canonical");
        let Fact::Hostname(h) = &facts[1].rec.fact else { panic!() };
        assert_eq!(h.fqdn, "box.htb");
        // the same identity in another engagement is another fact
        let other = s.create_engagement(None).await.unwrap();
        let d = s.upsert_facts(other, vec![rec(host("box.htb"), "httpx_jsonl", Confidence::Observed, ScopeStatus::PendingApproval)]).await.unwrap();
        assert_eq!(d[0].novelty, Novelty::New);
        assert_ne!(d[0].fact_id, c[0].fact_id);
    }

    #[tokio::test]
    async fn every_kind_round_trips_through_the_store_and_the_views() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(None).await.unwrap();
        let recs: Vec<FactRecord> = one_of_each().into_iter().map(|f| rec(f, "nmap_xml", Confidence::Observed, ScopeStatus::InScope)).collect();
        let res = s.upsert_facts(eng, recs.clone()).await.unwrap();
        assert!(res.iter().all(|r| r.novelty == Novelty::New));
        let got = s.query_facts(FactQuery { eng, ..FactQuery::default() }).await.unwrap();
        assert_eq!(got.iter().map(|f| &f.rec.fact).collect::<Vec<_>>(), recs.iter().map(|r| &r.fact).collect::<Vec<_>>());
        let res2 = s.upsert_facts(eng, recs).await.unwrap();
        assert!(res2.iter().all(|r| r.novelty == Novelty::Unchanged), "{:?}", res2);
        // every view answers, and no column ever carries `_src`
        let report: Vec<(String, i64)> = s
            .read(|c| {
                let mut out = Vec::new();
                for (name, _) in crate::fact::views::VIEWS {
                    let mut st = c.prepare(&format!("SELECT * FROM {}", name))?;
                    let n = st.column_count();
                    let rows = st.query_map([], |r| (0..n).map(|i| r.get::<_, rusqlite::types::Value>(i)).collect::<rusqlite::Result<Vec<_>>>())?;
                    let mut count = 0;
                    for row in rows {
                        for v in row? {
                            if let rusqlite::types::Value::Text(t) = v {
                                assert!(!t.contains("_src"), "{} projects _src", name);
                            }
                        }
                        count += 1;
                    }
                    out.push((name.to_string(), count));
                }
                Ok(out)
            })
            .await
            .unwrap();
        for (name, count) in &report {
            if name.as_str() != "v_approvals_pending" {
                assert!(*count >= 1, "{} is empty", name);
            }
        }
        // the compat views see the host's facts through its mirrored targets row
        let creds: i64 = s.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM credentials", [], |r| r.get(0))?)).await.unwrap();
        assert_eq!(creds, 1);
    }

    #[tokio::test]
    async fn host_facts_mirror_targets_and_set_scope_follows() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(None).await.unwrap();
        let host = Fact::Host(Host { ip: ip(), provider: None, cdn: false });
        let r = s.upsert_facts(eng, vec![rec(host, "", Confidence::Observed, ScopeStatus::PendingApproval)]).await.unwrap();
        let target = |s: &StoreHandle| {
            let s = s.clone();
            async move {
                s.read(move |c| Ok(c.query_row("SELECT host, scope, scope_evidence FROM targets WHERE engagement_id=?1", [eng], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)))?))
                    .await
                    .unwrap()
            }
        };
        assert_eq!(target(&s).await, ("10.129.100.177".to_string(), "pending_approval".to_string(), Some(String::new())));
        s.set_scope(r[0].fact_id, ScopeStatus::InScope, "explicit").await.unwrap();
        assert_eq!(target(&s).await, ("10.129.100.177".to_string(), "in_scope".to_string(), Some("explicit".to_string())));
        let f = s.query_facts(FactQuery { eng, scopes: vec![ScopeStatus::InScope], ..FactQuery::default() }).await.unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].scope_reason, "explicit");
        assert!(s.set_scope(999, ScopeStatus::InScope, "x").await.is_err());
    }

    #[tokio::test]
    async fn query_facts_filters() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(None).await.unwrap();
        let recs: Vec<FactRecord> = one_of_each()
            .into_iter()
            .enumerate()
            .map(|(i, f)| rec(f, "nmap_xml", Confidence::Observed, if i % 2 == 0 { ScopeStatus::InScope } else { ScopeStatus::PendingApproval }))
            .collect();
        let ids: Vec<i64> = s.upsert_facts(eng, recs).await.unwrap().iter().map(|r| r.fact_id).collect();
        let q = |q: FactQuery| {
            let s = s.clone();
            async move { s.query_facts(q).await.unwrap().iter().map(|f| f.id).collect::<Vec<_>>() }
        };
        assert_eq!(q(FactQuery { eng, ..FactQuery::default() }).await, ids);
        assert_eq!(q(FactQuery { eng, kinds: vec![FactKind::Service, FactKind::Port], ..FactQuery::default() }).await, vec![ids[2], ids[3]]);
        assert_eq!(q(FactQuery { eng, subject: Some(Subject::Name("box.htb".into())), ..FactQuery::default() }).await.len(), 7);
        let mapped: IpAddr = "::ffff:10.129.100.177".parse().unwrap();
        assert_eq!(q(FactQuery { eng, subject: Some(Subject::Ip(mapped)), kinds: vec![FactKind::Host], ..FactQuery::default() }).await, vec![ids[0]]);
        assert_eq!(q(FactQuery { eng, scopes: vec![ScopeStatus::PendingApproval], ..FactQuery::default() }).await.len(), ids.len() / 2);
        assert_eq!(q(FactQuery { eng, after_id: Some(ids[28]), ..FactQuery::default() }).await, ids[29..].to_vec());
        assert_eq!(q(FactQuery { eng, limit: Some(3), ..FactQuery::default() }).await, ids[..3].to_vec());
        assert!(q(FactQuery { eng: eng + 1, ..FactQuery::default() }).await.is_empty());
        // the index rebuilt from query_facts on resume
        let mut idx = crate::fact::FactIndex::new();
        for f in s.query_facts(FactQuery { eng, ..FactQuery::default() }).await.unwrap() {
            idx.insert(f);
        }
        assert_eq!(idx.len(), ids.len());
    }

    /// A real fact to reference: lane runs and approvals point at facts (foreign keys are on).
    async fn some_fact(s: &StoreHandle, eng: i64, port: u16) -> i64 {
        let f = Fact::Port(Port { ip: ip(), port, proto: Proto::Tcp, state: PortState::Open });
        s.upsert_facts(eng, vec![rec(f, "naabu_jsonl", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap()[0].fact_id
    }

    fn claim(eng: i64, trig: i64, key: &str, primary: &str, refires: u8) -> LaneClaim {
        LaneClaim { eng, lane_id: "smb-share-ls".into(), instance_key: key.into(), primary: primary.into(), trigger_fact_id: trig, bound_fact_ids: vec![2, 3], mode: Mode::Loud, max_refires: refires }
    }

    #[tokio::test]
    async fn claims_once_per_instance_with_refires_and_generations() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(None).await.unwrap();
        let t = some_fact(&s, eng, 445).await;
        let first = s.claim_lane_run(claim(eng, t, "p#a", "p", 2)).await.unwrap();
        assert!(first.is_some());
        assert_eq!(s.claim_lane_run(claim(eng, t, "p#a", "p", 2)).await.unwrap(), None, "an existing row means no new instance");
        // better key_attrs → new instances, up to 1 + max_refires per (lane, primary)
        assert!(s.claim_lane_run(claim(eng, t, "p#b", "p", 2)).await.unwrap().is_some());
        assert!(s.claim_lane_run(claim(eng, t, "p#c", "p", 2)).await.unwrap().is_some());
        assert_eq!(s.claim_lane_run(claim(eng, t, "p#d", "p", 2)).await.unwrap(), None, "max_refires reached");
        // another primary is independent, and "p" is not a prefix match for "pq"
        assert!(s.claim_lane_run(claim(eng, t, "pq#a", "pq", 0)).await.unwrap().is_some());
        // stealth is another instance
        let mut stealth = claim(eng, t, "p#a", "p", 2);
        stealth.mode = Mode::Stealth;
        assert!(s.claim_lane_run(stealth).await.unwrap().is_some());
        // --force bumps force_gen: everything can run again
        s.write(move |c| Ok(c.execute("UPDATE engagements SET force_gen=force_gen+1 WHERE id=?1", [eng])?)).await.unwrap();
        let again = s.claim_lane_run(claim(eng, t, "p#a", "p", 2)).await.unwrap();
        assert!(again.is_some());

        let id = first.unwrap();
        s.set_lane_state(id, LaneState::Running, "").await.unwrap();
        s.set_lane_state(id, LaneState::Done, "parsed").await.unwrap();
        assert!(s.set_lane_state(9999, LaneState::Done, "").await.is_err());
        let rows = s.lane_runs(eng, &[]).await.unwrap();
        assert_eq!(rows.len(), 6);
        let done = s.lane_runs(eng, &[LaneState::Done]).await.unwrap();
        assert_eq!(done.len(), 1);
        let d = &done[0];
        assert_eq!((d.id, d.state, d.reason.as_str(), d.attempts, d.gen), (id, LaneState::Done, "parsed", 1, 0));
        assert!(d.started.is_some() && d.finished.is_some());
        assert_eq!(d.bound_fact_ids, vec![2, 3]);
        assert_eq!(s.lane_runs(eng, &[LaneState::Pending]).await.unwrap().iter().find(|r| Some(r.id) == again).map(|r| r.gen), Some(1));
    }

    #[tokio::test]
    async fn runs_and_memory_skip() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(None).await.unwrap();
        let t = some_fact(&s, eng, 22).await;
        let lr = s.claim_lane_run(claim(eng, t, "k", "k", 3)).await.unwrap().unwrap();
        let start = RunStart {
            eng,
            target: "10.129.100.177".into(),
            port: Some(22),
            proto: Some(Proto::Tcp),
            lane_id: "ssh-audit-loud".into(),
            lane_run_id: lr,
            fingerprint: "ssh|openssh|9.6p1|".into(),
            risk: Risk::Safe,
            mode: Mode::Loud,
            parser: "ssh_audit_json".into(),
            why: "audit".into(),
            argv: vec!["ssh-audit".into(), "-j".into(), "10.129.100.177:22".into()],
            started: 1_700_000_000,
        };
        let run = s.begin_run(start.clone()).await.unwrap();
        assert_eq!(s.finished_run(eng, "ssh-audit-loud", "ssh|openssh|9.6p1|").await.unwrap(), None, "a running run is not remembered");
        s.finish_run(run, RunEnd { status: Classification::Info, evidence: "\x1b]0;x\x07kex ok".into(), exit_code: Some(0), secs: 1.5, output_path: "/tmp/lane".into() }).await.unwrap();
        let row = s.finished_run(eng, "ssh-audit-loud", "ssh|openssh|9.6p1|").await.unwrap().unwrap();
        assert_eq!((row.id, row.eng, row.status, row.evidence.as_str(), row.output_path.as_str()), (run, eng, Classification::Info, "kex ok", "/tmp/lane"));
        assert_eq!(s.finished_run(eng, "ssh-audit-loud", "other").await.unwrap(), None);
        let (argv, cmd, lrid, mode): (String, String, i64, String) =
            s.read(move |c| Ok(c.query_row("SELECT argv_json, cmd, lane_run_id, mode FROM runs WHERE id=?1", [run], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?)).await.unwrap();
        assert_eq!(serde_json::from_str::<Vec<String>>(&argv).unwrap(), start.argv);
        assert_eq!((cmd.as_str(), lrid, mode.as_str()), ("ssh-audit -j 10.129.100.177:22", lr, "loud"));
        assert_eq!(s.lane_runs(eng, &[]).await.unwrap()[0].run_id, Some(run));
        // a second run on the same target reuses its targets row
        let run2 = s.begin_run(RunStart { lane_run_id: 0, ..start }).await.unwrap();
        let targets: i64 = s.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM targets", [], |r| r.get(0))?)).await.unwrap();
        assert_eq!(targets, 1);
        assert!(run2 > run);
        assert!(s.finish_run(424242, RunEnd { status: Classification::Failed, evidence: String::new(), exit_code: None, secs: 0.0, output_path: String::new() }).await.is_err());
    }

    fn approval(eng: i64, kind: ApprovalKind, fact: Option<i64>, batch: Option<&str>) -> NewApproval {
        NewApproval {
            eng,
            kind,
            fact_id: fact,
            lane_run_id: None,
            batch_key: batch.map(Into::into),
            summary: "approve \x1b[31mthis\x1b[0m".into(),
            evidence: "cdn".into(),
            argv: Some(vec!["nuclei".into(), "-u".into(), "http://x".into()]),
        }
    }

    #[tokio::test]
    async fn approvals_open_once_while_pending() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(None).await.unwrap();
        let f = some_fact(&s, eng, 443).await;
        let a = s.approval_open(approval(eng, ApprovalKind::ScopeThirdParty, Some(f), None)).await.unwrap().unwrap();
        assert_eq!(s.approval_open(approval(eng, ApprovalKind::ScopeThirdParty, Some(f), None)).await.unwrap(), None);
        // NULL fact/lane/batch still dedup: the expression index COALESCEs them
        let cap = s.approval_open(approval(eng, ApprovalKind::Cap, None, Some("hostname-cap"))).await.unwrap().unwrap();
        assert_eq!(s.approval_open(approval(eng, ApprovalKind::Cap, None, Some("hostname-cap"))).await.unwrap(), None);
        assert!(s.approval_open(approval(eng, ApprovalKind::Endpoint, Some(f), None)).await.unwrap().is_some(), "another kind is another row");
        let open = s.open_approvals(eng).await.unwrap();
        assert_eq!(open.len(), 3);
        assert_eq!(open[0].summary, "approve this", "summary is sanitised");
        assert_eq!(open[0].argv.as_deref(), Some(&["nuclei".to_string(), "-u".into(), "http://x".into()][..]));
        let decided = s.approval_decide(a, true).await.unwrap();
        assert_eq!((decided.state, decided.kind), (ApprovalState::Approved, ApprovalKind::ScopeThirdParty));
        assert!(decided.decided.is_some());
        // deciding again changes nothing
        assert_eq!(s.approval_decide(a, false).await.unwrap().state, ApprovalState::Approved);
        // a decided row does not block a later re-queue
        assert!(s.approval_open(approval(eng, ApprovalKind::ScopeThirdParty, Some(f), None)).await.unwrap().is_some());
        s.approval_decide(cap, false).await.unwrap();
        assert!(s.approval_open(approval(eng, ApprovalKind::Cap, None, Some("hostname-cap"))).await.unwrap().is_some());
        assert_eq!(s.open_approvals(eng).await.unwrap().len(), 3);
        assert!(s.approval_decide(777, true).await.is_err());
        let pending: i64 = s.read(|c| Ok(c.query_row("SELECT COUNT(*) FROM v_approvals_pending", [], |r| r.get(0))?)).await.unwrap();
        assert_eq!(pending, 3);
    }

    #[tokio::test]
    async fn lessons_count_per_class() {
        let (_d, s) = tmp();
        let hit = |class: Classification| LessonHit { key: "service|smb|samba smbd".into(), lane_id: "smb-share-ls".into(), class, target: "10.129.100.177".into(), evidence: "Public".into() };
        for c in [Classification::Finding, Classification::Info, Classification::Negative, Classification::Negative, Classification::Failed] {
            s.bump_lesson(hit(c)).await.unwrap();
        }
        let row: (i64, i64, i64, i64, String) = s
            .read(|c| {
                Ok(c.query_row("SELECT runs,hits,infos,negs,last_hit_target FROM lessons WHERE key='service|smb|samba smbd' AND rule_id='smb-share-ls'", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?)
            })
            .await
            .unwrap();
        assert_eq!(row, (4, 1, 1, 2, "10.129.100.177".to_string()), "failures are not lessons");
    }

    #[tokio::test]
    async fn users_filed_under_netbios_follow_domain_info() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(None).await.unwrap();
        let user = |p: &str, d: &str, src: &str| {
            rec(Fact::User(User { principal: p.into(), domain: Some(d.into()), sources: BTreeSet::from([src.to_string()]), display_name: None }), "netexec_smb", Confidence::Observed, ScopeStatus::InScope)
        };
        // before any DomainInfo, the NetBIOS name is kept
        let a = s.upsert_facts(eng, vec![user("jsmith", "IRONCLAD", "rid_cycling"), user("JSmith", "ironclad.htb", "ldap")]).await.unwrap();
        assert_ne!(a[0].fact_id, a[1].fact_id);
        // a lane run on the NetBIOS-filed user: its reference must follow the re-key
        let lr = LaneClaim { eng, lane_id: "user-check".into(), instance_key: "k".into(), primary: "k".into(), trigger_fact_id: a[0].fact_id, bound_fact_ids: vec![], mode: Mode::Loud, max_refires: 0 };
        s.claim_lane_run(lr).await.unwrap().unwrap();
        let solo = s.upsert_facts(eng, vec![user("mlee", "IRONCLAD", "rid_cycling")]).await.unwrap();
        // the DomainInfo maps IRONCLAD → ironclad.htb: users are re-keyed, duplicates absorbed
        let di = DomainInfo { dns_name: "ironclad.htb".into(), netbios: Some("IRONCLAD".into()), sid: None, functional_level: None, forest: None, base_dn: None };
        s.upsert_facts(eng, vec![rec(Fact::DomainInfo(di), "ldif_rootdse", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap();
        let users = s.query_facts(FactQuery { eng, kinds: vec![FactKind::User], ..FactQuery::default() }).await.unwrap();
        let keys: Vec<String> = users.iter().map(|u| u.rec.fact.identity()).collect();
        assert_eq!(keys, vec!["ironclad.htb|jsmith".to_string(), "ironclad.htb|mlee".to_string()]);
        let Fact::User(j) = &users[0].rec.fact else { panic!() };
        assert_eq!(j.sources, BTreeSet::from(["ldap".to_string(), "rid_cycling".to_string()]));
        assert_eq!(users[1].id, solo[0].fact_id, "a re-key keeps the fact id");
        assert_eq!(users[0].id, a[1].fact_id, "the DNS-filed fact absorbed the NetBIOS one");
        assert_eq!(s.lane_runs(eng, &[]).await.unwrap()[0].trigger_fact_id, a[1].fact_id);
        let subject: String = s.read(|c| Ok(c.query_row("SELECT subject FROM facts WHERE kind='user' AND identity='ironclad.htb|mlee'", [], |r| r.get(0))?)).await.unwrap();
        assert_eq!(subject, "domain:ironclad.htb");
        // after it, a NetBIOS-filed user lands on the DNS name directly
        let later = s.upsert_facts(eng, vec![user("MLEE", "ironclad", "kerbrute")]).await.unwrap();
        assert_eq!(later[0].fact_id, solo[0].fact_id);
    }

    /// nxc's bare `DomainInfo{dns_name: "ironclad"}` arrives first; the dotted one that LDAP/NTLM
    /// report later wins, for users filed before and after it.
    #[tokio::test]
    async fn a_dotted_domain_info_beats_a_bare_netbios_one() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(None).await.unwrap();
        let user = |p: &str, d: &str| rec(Fact::User(User { principal: p.into(), domain: Some(d.into()), sources: BTreeSet::from(["rid_cycling".to_string()]), display_name: None }), "netexec_smb", Confidence::Observed, ScopeStatus::InScope);
        let di = |dns: &str, parser: &str| rec(Fact::DomainInfo(DomainInfo { dns_name: dns.into(), netbios: Some("IRONCLAD".into()), sid: None, functional_level: None, forest: None, base_dn: None }), parser, Confidence::Observed, ScopeStatus::InScope);
        let keys = |s: &StoreHandle| {
            let s = s.clone();
            async move {
                let mut k: Vec<String> = s.query_facts(FactQuery { eng, kinds: vec![FactKind::User], ..FactQuery::default() }).await.unwrap().iter().map(|u| u.rec.fact.identity()).collect();
                k.sort();
                k
            }
        };
        // only the bare one: users map to it (nothing better is known yet)
        s.upsert_facts(eng, vec![di("ironclad", "netexec_smb")]).await.unwrap();
        s.upsert_facts(eng, vec![user("jsmith", "IRONCLAD")]).await.unwrap();
        assert_eq!(keys(&s).await, vec!["ironclad|jsmith".to_string()]);
        // the dotted one arrives: existing users move, new ones land on it, not on the older bare row
        s.upsert_facts(eng, vec![di("ironclad.htb", "ldif_rootdse")]).await.unwrap();
        assert_eq!(keys(&s).await, vec!["ironclad.htb|jsmith".to_string()]);
        s.upsert_facts(eng, vec![user("mlee", "IRONCLAD"), user("akaye", "ironclad")]).await.unwrap();
        assert_eq!(keys(&s).await, vec!["ironclad.htb|akaye".to_string(), "ironclad.htb|jsmith".into(), "ironclad.htb|mlee".into()]);
        // the bare one refined later (a changed fact re-runs the re-key) pulls nobody back
        let refined = DomainInfo { dns_name: "ironclad".into(), netbios: Some("IRONCLAD".into()), sid: Some("S-1-5-21-1".into()), functional_level: None, forest: None, base_dn: None };
        let up = s.upsert_facts(eng, vec![rec(Fact::DomainInfo(refined), "netexec_smb", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap();
        assert!(matches!(up[0].novelty, Novelty::Changed { .. }));
        assert_eq!(keys(&s).await, vec!["ironclad.htb|akaye".to_string(), "ironclad.htb|jsmith".into(), "ironclad.htb|mlee".into()]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_writers_are_batched_and_read_their_writes() {
        let (_d, s) = tmp();
        let eng = s.create_engagement(None).await.unwrap();
        let mut tasks = Vec::new();
        for i in 0..64u16 {
            let s = s.clone();
            tasks.push(tokio::spawn(async move {
                let f = Fact::Port(Port { ip: "10.0.0.1".parse().unwrap(), port: 1000 + i, proto: Proto::Tcp, state: PortState::Open });
                let r = s.upsert_facts(eng, vec![rec(f, "naabu_jsonl", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap();
                // the reply comes after the commit: the read pool already sees it
                let seen = s.query_facts(FactQuery { eng, after_id: Some(r[0].fact_id - 1), limit: Some(1), ..FactQuery::default() }).await.unwrap();
                assert_eq!(seen[0].id, r[0].fact_id);
                r[0].fact_id
            }));
        }
        let mut ids = Vec::new();
        for t in tasks {
            ids.push(t.await.unwrap());
        }
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 64);
        assert_eq!(s.query_facts(FactQuery { eng, kinds: vec![FactKind::Port], ..FactQuery::default() }).await.unwrap().len(), 64);
    }

    #[tokio::test]
    async fn a_failing_request_rolls_back_alone() {
        let (_d, s) = tmp();
        let bad = s.clone();
        let failing = tokio::spawn(async move {
            bad.write(|c| {
                c.execute("INSERT INTO notes(key,note,created) VALUES('bad','must not persist',0)", [])?;
                Err::<(), _>(StoreError::Db("boom".into()))
            })
            .await
        });
        let good = s.write(|c| Ok(c.execute("INSERT INTO notes(key,note,created) VALUES('good','kept',0)", [])?)).await;
        assert_eq!(failing.await.unwrap(), Err(StoreError::Db("boom".into())));
        assert_eq!(good, Ok(1));
        let keys: Vec<String> = s
            .read(|c| {
                let mut st = c.prepare("SELECT key FROM notes ORDER BY id")?;
                let rows = st.query_map([], |r| r.get(0))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
            .unwrap();
        assert_eq!(keys, vec!["good".to_string()]);
        // a panicking request is rolled back and the writer keeps serving
        let p = s.write(|_c| -> Result<()> { panic!("job panics") }).await;
        assert_eq!(p, Err(StoreError::Closed));
        assert!(s.create_engagement(None).await.is_ok());
    }

    #[tokio::test]
    async fn reopening_keeps_everything() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("beskar-v2.db");
        let eng = {
            let s = StoreHandle::open(&path).unwrap();
            let eng = s.create_engagement(Some("keep".into())).await.unwrap();
            s.upsert_facts(eng, vec![rec(one_of_each().remove(0), "", Confidence::Observed, ScopeStatus::InScope)]).await.unwrap();
            eng
        };
        let s = StoreHandle::open(&path).unwrap();
        assert_eq!(s.query_facts(FactQuery { eng, ..FactQuery::default() }).await.unwrap().len(), 1);
        assert_eq!(s.path(), path.as_path());
        assert!(StoreHandle::default_path().ends_with("beskar.db"), "the canonical store is beskar.db");
    }

    #[test]
    fn refuses_to_open_a_legacy_store_as_v2() {
        // only the canonical beskar.db is cut over (migrate.rs tests); an old-format file anywhere
        // else is never written
        let d = tempfile::tempdir().unwrap();
        let legacy = d.path().join("old-beskar.db");
        drop(super::migrate::legacy_fixture::LegacyDb::open_at(&legacy).unwrap());
        let before = std::fs::read(&legacy).unwrap();
        assert!(StoreHandle::open(&legacy).is_err());
        assert_eq!(std::fs::read(&legacy).unwrap(), before);
    }
}

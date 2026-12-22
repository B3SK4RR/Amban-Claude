//! The `/etc/hosts` actor: one task, the only writer, running as root inside the hunt process. One marked
//! block per engagement, `# >>> beskar:<store>:<eng> >>>` ([`store_tag`] hashes the data dir); a backup
//! before the first edit, atomic writes. A hunt touches only its own store's blocks, never another store's
//! or an old unkeyed one. DNS is asked only for a name that could otherwise be written.
use super::denylist::Denylist;
use super::{generic, org};
use crate::event::{EngineEvent, EventSink};
use crate::fact::validate;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io::{self, Write as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostsReq {
    Ensure { eng: i64, ip: IpAddr, name: String, fact_id: i64 },
    Remove { eng: i64, name: String },
    Clean { eng: i64 },
    List { eng: i64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostsOutcome {
    Written,
    AlreadyResolves,
    Moved { from_eng: i64 },
    Rejected(Rejection),
    Conflict { existing: IpAddr, source: ConflictSource },
    HeldForApproval(HoldReason),
    NoRoot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rejection {
    Grammar,
    NotSeedOrg,
    Denylisted,
    NotInScope,
    PublicName,
    PublicLookupUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConflictSource {
    ManualLine,
    PublicDns,
    OperatorDns,
    OtherRunningEngagement(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HoldReason {
    ReservedSuffix,
    OperatorResolverDomain,
}

/// Where the actor reads and writes. Production uses `HostsConfig::system()`; tests inject temp paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostsConfig {
    pub hosts_path: PathBuf,
    /// cross-process `flock` around read-modify-write
    pub lock_path: PathBuf,
    /// last 10 backups are kept
    pub backup_dir: PathBuf,
}

impl HostsConfig {
    pub fn system() -> HostsConfig {
        HostsConfig {
            hosts_path: PathBuf::from("/etc/hosts"),
            lock_path: PathBuf::from("/run/beskar-hosts.lock"),
            backup_dir: PathBuf::from("/var/lib/beskar/hosts-backups"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostsError {
    NotImplemented,
    /// The actor task is gone.
    Closed,
}

impl fmt::Display for HostsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostsError::NotImplemented => f.write_str("not implemented yet"),
            HostsError::Closed => f.write_str("hosts actor is gone"),
        }
    }
}

impl std::error::Error for HostsError {}

// ---------------------------------------------------------------------------------------------
// Policy, resolver and lock seams
// ---------------------------------------------------------------------------------------------

/// What the actor needs from the scope engine for one engagement (`ScopeEngine::hosts_policy`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostsPolicy {
    /// rule 2: the org's seed-bound registrable domains
    pub registrable_domains: BTreeSet<String>,
    /// rule 7: domains in the org chain from a non-SAN source
    pub chain_domains: BTreeSet<String>,
    /// rule 7: the operator's own `search`/`domain` lines
    pub resolver_domains: BTreeSet<String>,
    /// rule 3: runtime denylist additions (apt, LLM, proxy, interactsh)
    pub extra_denylist: BTreeSet<String>,
    /// rule 4: `(name, ip)` of every InScope `Resolution`/`Vhost`
    pub in_scope: BTreeSet<(String, IpAddr)>,
    /// `(name, ip)` of redirects to another public domain: looked up, never written
    pub to_confirm: BTreeSet<(String, IpAddr)>,
    /// rule 7: names the operator approved through a `HostsException`
    pub approved_exceptions: BTreeSet<String>,
    /// rule 5: `--offline` skips the lookup; only lab-suffix names are written
    pub offline: bool,
}

/// The operator's resolver's answer for one name (rule 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    Addrs(Vec<IpAddr>),
    /// NXDOMAIN or NODATA: the only answers that make a name writable
    NoRecords,
    /// timeout, SERVFAIL, unreachable resolver: never fails open
    Unavailable(String),
}

/// The operator's own DNS. Production: `SystemResolver`.
#[async_trait::async_trait]
pub trait OperatorResolver: Send + Sync {
    async fn lookup(&self, name: &str) -> Lookup;
}

/// The servers in `/etc/resolv.conf`, through hickory with `use_hosts_file = Never` (so
/// `/etc/hosts` itself is not consulted) and the name asked as an FQDN (no search-list suffixes).
pub struct SystemResolver {
    inner: tokio::sync::OnceCell<Option<hickory_resolver::TokioResolver>>,
    timeout: Duration,
}

impl SystemResolver {
    pub fn new(timeout: Duration) -> SystemResolver {
        SystemResolver { inner: tokio::sync::OnceCell::new(), timeout }
    }

    fn build(timeout: Duration) -> Option<hickory_resolver::TokioResolver> {
        let mut b = hickory_resolver::TokioResolver::builder_tokio().ok()?;
        let o = b.options_mut();
        o.use_hosts_file = hickory_resolver::config::ResolveHosts::Never;
        o.timeout = timeout;
        o.attempts = 1;
        o.cache_size = 0;
        b.build().ok()
    }
}

#[async_trait::async_trait]
impl OperatorResolver for SystemResolver {
    async fn lookup(&self, name: &str) -> Lookup {
        let t = self.timeout;
        let Some(r) = self.inner.get_or_init(|| async move { SystemResolver::build(t) }).await else {
            return Lookup::Unavailable("no usable resolver configuration".into());
        };
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        match r.lookup_ip(fqdn.as_str()).await {
            Ok(l) => {
                let v: Vec<IpAddr> = l.iter().collect();
                if v.is_empty() {
                    Lookup::NoRecords
                } else {
                    Lookup::Addrs(v)
                }
            }
            Err(e) if e.is_no_records_found() => Lookup::NoRecords,
            Err(e) => Lookup::Unavailable(e.to_string()),
        }
    }
}

/// A fixed answer table (tests, and fake-tool runs). Unlisted names get `default`
/// (`NoRecords` unless set). Every question is recorded.
#[derive(Clone, Debug, Default)]
pub struct StaticResolver {
    pub answers: BTreeMap<String, Lookup>,
    pub default: Option<Lookup>,
    asked: Arc<Mutex<Vec<String>>>,
    /// how long each answer takes
    pub delay: Duration,
}

impl StaticResolver {
    pub fn new() -> StaticResolver {
        StaticResolver::default()
    }

    pub fn answer(mut self, name: &str, l: Lookup) -> StaticResolver {
        self.answers.insert(name.to_ascii_lowercase(), l);
        self
    }

    pub fn otherwise(mut self, l: Lookup) -> StaticResolver {
        self.default = Some(l);
        self
    }

    /// The names asked so far.
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

#[async_trait::async_trait]
impl OperatorResolver for StaticResolver {
    async fn lookup(&self, name: &str) -> Lookup {
        if let Ok(mut a) = self.asked.lock() {
            a.push(name.to_string());
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.answers.get(&name.to_ascii_lowercase()).cloned().or_else(|| self.default.clone()).unwrap_or(Lookup::NoRecords)
    }
}

/// Is another engagement's hunt running? Engagement ids are per store (data dir), so
/// the locks also name their store: the actor keys its block with it.
pub trait EngagementLocks: Send + Sync {
    fn is_running(&self, eng: i64) -> bool;

    /// The store these engagement ids belong to ([`store_tag`] of its data dir). `None` keeps the
    /// old block marker without a store (tests that inject `StaticLocks`).
    fn store(&self) -> Option<String> {
        None
    }
}

/// Production: the engagement lock can be taken, so its owner is not running. A missing lock
/// file means no hunt ever held it.
#[derive(Clone, Debug)]
pub struct FlockLocks {
    pub data_dir: PathBuf,
}

impl EngagementLocks for FlockLocks {
    fn is_running(&self, eng: i64) -> bool {
        let p = crate::sched::control::lock_path(&self.data_dir, eng);
        if !p.exists() {
            return false;
        }
        #[cfg(unix)]
        {
            // Ok(Some(lock)): we got it, so nobody holds it; it is released at once
            !matches!(crate::sys::try_lock_exclusive(&p), Ok(Some(_)))
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    fn store(&self) -> Option<String> {
        Some(store_tag(&self.data_dir))
    }
}

/// A fixed set of running engagements (tests). No store: the actor writes old unkeyed markers.
#[derive(Clone, Debug, Default)]
pub struct StaticLocks(pub BTreeSet<i64>);

impl EngagementLocks for StaticLocks {
    fn is_running(&self, eng: i64) -> bool {
        self.0.contains(&eng)
    }
}

/// A fixed set of running engagements in a named store (tests).
#[derive(Clone, Debug, Default)]
pub struct StoreLocks {
    pub store: String,
    pub running: BTreeSet<i64>,
}

impl EngagementLocks for StoreLocks {
    fn is_running(&self, eng: i64) -> bool {
        self.running.contains(&eng)
    }

    fn store(&self) -> Option<String> {
        Some(self.store.clone())
    }
}

/// A short, stable id of a store: the first 12 hex digits of the SHA-256 of its data dir's
/// canonical path (the path as given when it does not exist yet). Two data dirs never share
/// engagement ids, so `/etc/hosts` blocks are keyed by store and engagement.
pub fn store_tag(data_dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let p = std::fs::canonicalize(data_dir).unwrap_or_else(|_| {
        if data_dir.is_absolute() {
            data_dir.to_path_buf()
        } else {
            std::env::current_dir().map(|d| d.join(data_dir)).unwrap_or_else(|_| data_dir.to_path_buf())
        }
    });
    let h = Sha256::digest(p.to_string_lossy().as_bytes());
    h.iter().take(6).map(|b| format!("{:02x}", b)).collect()
}

/// One beskar block's owner: a store and an engagement of it. `store: None` is an old unkeyed
/// block (`# >>> beskar:<eng> >>>`): nobody can tell which data dir wrote it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockKey {
    pub store: Option<String>,
    pub eng: i64,
}

impl BlockKey {
    pub fn new(store: Option<String>, eng: i64) -> BlockKey {
        BlockKey { store, eng }
    }

    /// An old unkeyed block of engagement `eng`.
    pub fn legacy(eng: i64) -> BlockKey {
        BlockKey { store: None, eng }
    }

    /// Engagement `eng` of the store at `crate::store::data_dir()` (what a hunt and `beskar hosts`
    /// of this data dir write and clean).
    pub fn this_store(eng: i64) -> BlockKey {
        BlockKey { store: Some(store_tag(&crate::store::data_dir())), eng }
    }

    /// `# >>> beskar:<store>:<eng> >>>`, or the old `# >>> beskar:<eng> >>>`.
    pub fn marker(&self) -> String {
        match &self.store {
            Some(s) => format!("# >>> beskar:{}:{} >>>", s, self.eng),
            None => begin_marker(self.eng),
        }
    }
}

impl fmt::Display for BlockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.store {
            Some(s) => write!(f, "#{} (store {})", self.eng, s),
            None => write!(f, "#{} (old marker, store unknown)", self.eng),
        }
    }
}

/// `rename(2)`, injectable so the EBUSY/EXDEV fallback is testable.
pub type RenameFn = fn(&Path, &Path) -> io::Result<()>;

fn std_rename(a: &Path, b: &Path) -> io::Result<()> {
    std::fs::rename(a, b)
}

/// Everything besides the paths.
#[derive(Clone)]
pub struct HostsOptions {
    pub resolver: Arc<dyn OperatorResolver>,
    pub locks: Arc<dyn EngagementLocks>,
    /// without root (`NoRoot`) every name is Pinned
    pub require_root: bool,
    /// every change emits `EngineEvent::HostsFileChanged`
    pub sink: Option<Arc<dyn EventSink>>,
    pub rename: RenameFn,
    pub max_backups: usize,
}

impl HostsOptions {
    /// The operator's resolver, the real engagement locks, root required, 10 backups.
    pub fn system() -> HostsOptions {
        HostsOptions {
            resolver: Arc::new(SystemResolver::new(Duration::from_secs(3))),
            locks: Arc::new(FlockLocks { data_dir: crate::store::data_dir() }),
            require_root: true,
            sink: None,
            rename: std_rename,
            max_backups: 10,
        }
    }
}

impl fmt::Debug for HostsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostsOptions").field("require_root", &self.require_root).field("max_backups", &self.max_backups).field("sink", &self.sink.is_some()).finish()
    }
}

// ---------------------------------------------------------------------------------------------
// The file model
// ---------------------------------------------------------------------------------------------

/// The old marker `# >>> beskar:<eng> >>>` (no store); [`BlockKey::marker`] writes the
/// current one.
pub fn begin_marker(eng: i64) -> String {
    format!("# >>> beskar:{} >>>", eng)
}

/// `# <<< beskar <<<`
pub const END_MARKER: &str = "# <<< beskar <<<";

/// `beskar:<eng>` (old) or `beskar:<12 hex>:<eng>`.
fn parse_begin(line: &str) -> Option<BlockKey> {
    let inner = line.strip_prefix("# >>> beskar:")?.strip_suffix(" >>>")?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 18 && s.bytes().all(|b| b.is_ascii_digit());
    match inner.split_once(':') {
        None if digits(inner) => Some(BlockKey::legacy(inner.parse().ok()?)),
        Some((store, eng)) if store.len() == 12 && store.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) && digits(eng) => Some(BlockKey::new(Some(store.to_string()), eng.parse().ok()?)),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BlockLine {
    Entry(IpAddr, Vec<String>),
    /// anything else someone wrote inside our markers; kept verbatim
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Text(String),
    Block { key: BlockKey, lines: Vec<BlockLine> },
}

/// Who maps a name in the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// a line outside every beskar block
    Manual,
    /// inside a beskar block: which store's engagement
    Block(BlockKey),
}

/// `/etc/hosts` as lines outside blocks (kept byte for byte) and beskar blocks (exact whole-line
/// markers). An unterminated begin marker is left alone as text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostsFile {
    parts: Vec<Part>,
    trailing_newline: bool,
}

/// `ip name name…` with an optional `#` comment; `None` for comments and blank lines.
fn parse_entry(line: &str) -> Option<(IpAddr, Vec<String>)> {
    let body = line.split('#').next().unwrap_or("");
    let mut it = body.split_whitespace();
    let ip = it.next()?.parse::<IpAddr>().ok()?;
    let names: Vec<String> = it.map(|n| n.trim_end_matches('.').to_ascii_lowercase()).collect();
    (!names.is_empty()).then_some((ip.to_canonical(), names))
}

impl HostsFile {
    pub fn parse(text: &str) -> HostsFile {
        let trailing_newline = text.ends_with('\n');
        let body = text.strip_suffix('\n').unwrap_or(text);
        let lines: Vec<&str> = if text.is_empty() { Vec::new() } else { body.split('\n').collect() };
        let mut parts = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            if let Some(key) = parse_begin(lines[i]) {
                if let Some(end) = lines[i + 1..].iter().position(|l| *l == END_MARKER) {
                    let inner = &lines[i + 1..i + 1 + end];
                    let block = inner
                        .iter()
                        .map(|l| match parse_entry(l) {
                            Some((ip, names)) if !l.contains('#') => BlockLine::Entry(ip, names),
                            _ => BlockLine::Other(l.to_string()),
                        })
                        .collect();
                    parts.push(Part::Block { key, lines: block });
                    i += end + 2;
                    continue;
                }
            }
            parts.push(Part::Text(lines[i].to_string()));
            i += 1;
        }
        HostsFile { parts, trailing_newline }
    }

    pub fn render(&self) -> String {
        if self.parts.is_empty() {
            return String::new();
        }
        let mut out: Vec<String> = Vec::new();
        for p in &self.parts {
            match p {
                Part::Text(t) => out.push(t.clone()),
                Part::Block { key, lines } => {
                    out.push(key.marker());
                    for l in lines {
                        match l {
                            BlockLine::Entry(ip, names) => out.push(format!("{} {}", ip, names.join(" "))),
                            BlockLine::Other(t) => out.push(t.clone()),
                        }
                    }
                    out.push(END_MARKER.to_string());
                }
            }
        }
        let mut s = out.join("\n");
        if self.trailing_newline {
            s.push('\n');
        }
        s
    }

    /// Every `(ip, owner)` the file maps `name` to.
    pub fn owners(&self, name: &str) -> Vec<(IpAddr, Owner)> {
        let name = name.to_ascii_lowercase();
        let mut out = Vec::new();
        for p in &self.parts {
            match p {
                Part::Text(t) => {
                    if let Some((ip, names)) = parse_entry(t) {
                        if names.contains(&name) {
                            out.push((ip, Owner::Manual));
                        }
                    }
                }
                Part::Block { key, lines } => {
                    for l in lines {
                        if let BlockLine::Entry(ip, names) = l {
                            if names.contains(&name) {
                                out.push((*ip, Owner::Block(key.clone())));
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// `(ip, name)` of one block, in file order.
    pub fn entries_of(&self, key: &BlockKey) -> Vec<(IpAddr, String)> {
        self.blocks().remove(key).unwrap_or_default()
    }

    /// `(ip, name)` of every block of engagement `eng`, whatever its store (a hint for messages;
    /// edits always go through a [`BlockKey`]).
    pub fn entries(&self, eng: i64) -> Vec<(IpAddr, String)> {
        self.blocks().into_iter().filter(|(k, _)| k.eng == eng).flat_map(|(_, v)| v).collect()
    }

    /// Every beskar block.
    pub fn blocks(&self) -> BTreeMap<BlockKey, Vec<(IpAddr, String)>> {
        let mut out: BTreeMap<BlockKey, Vec<(IpAddr, String)>> = BTreeMap::new();
        for p in &self.parts {
            if let Part::Block { key, lines } = p {
                let v = out.entry(key.clone()).or_default();
                for l in lines {
                    if let BlockLine::Entry(ip, names) = l {
                        v.extend(names.iter().map(|n| (*ip, n.clone())));
                    }
                }
            }
        }
        out
    }

    /// Map `name` → `ip` in `key`'s block (one IP per name), creating the block at the end.
    pub fn insert(&mut self, key: &BlockKey, ip: IpAddr, name: &str) {
        let name = name.to_ascii_lowercase();
        self.remove_name(key, &name);
        let pos = self.parts.iter().position(|p| matches!(p, Part::Block { key: k, .. } if k == key));
        let idx = match pos {
            Some(i) => i,
            None => {
                self.parts.push(Part::Block { key: key.clone(), lines: Vec::new() });
                self.trailing_newline = true;
                self.parts.len() - 1
            }
        };
        if let Part::Block { lines, .. } = &mut self.parts[idx] {
            match lines.iter_mut().find_map(|l| match l {
                BlockLine::Entry(i, names) if *i == ip => Some(names),
                _ => None,
            }) {
                Some(names) => names.push(name),
                None => lines.push(BlockLine::Entry(ip, vec![name])),
            }
        }
    }

    /// Remove `name` from `key`'s block; an emptied line goes, an emptied block goes with its
    /// markers. `true` when something changed.
    pub fn remove_name(&mut self, key: &BlockKey, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        let mut changed = false;
        let mut empty_block = None;
        for (i, p) in self.parts.iter_mut().enumerate() {
            if let Part::Block { key: k, lines } = p {
                if k != key {
                    continue;
                }
                for l in lines.iter_mut() {
                    if let BlockLine::Entry(_, names) = l {
                        let before = names.len();
                        names.retain(|n| *n != name);
                        changed |= names.len() != before;
                    }
                }
                lines.retain(|l| !matches!(l, BlockLine::Entry(_, names) if names.is_empty()));
                if lines.is_empty() {
                    empty_block = Some(i);
                }
            }
        }
        if changed {
            if let Some(i) = empty_block {
                self.parts.remove(i);
            }
        }
        changed
    }

    /// Remove `key`'s whole block (markers included). `true` when there was one.
    pub fn remove_block(&mut self, key: &BlockKey) -> bool {
        let before = self.parts.len();
        self.parts.retain(|p| !matches!(p, Part::Block { key: k, .. } if k == key));
        self.parts.len() != before
    }

    /// Remove every block `which` selects; returns their keys.
    pub fn remove_blocks(&mut self, which: impl Fn(&BlockKey) -> bool) -> Vec<BlockKey> {
        let ids: Vec<BlockKey> = self.blocks().into_keys().filter(|k| which(k)).collect();
        self.parts.retain(|p| !matches!(p, Part::Block { key, .. } if which(key)));
        ids
    }
}

// ---------------------------------------------------------------------------------------------
// File operations (lock, backup, atomic write); shared with `beskar hosts --clean`
// ---------------------------------------------------------------------------------------------

/// The file, or an empty one when it does not exist.
pub fn read_file(path: &Path) -> io::Result<HostsFile> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(HostsFile::parse(&t)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(HostsFile::parse("")),
        Err(e) => Err(e),
    }
}

/// The cross-process lock around read-modify-write (`flock` on `lock_path`), held until dropped.
pub struct HostsLock {
    #[cfg(unix)]
    _lock: nix::fcntl::Flock<std::fs::File>,
}

pub fn lock(path: &Path) -> io::Result<HostsLock> {
    if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    #[cfg(unix)]
    {
        let f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        let l = nix::fcntl::Flock::lock(f, nix::fcntl::FlockArg::LockExclusive).map_err(|(_, e)| io::Error::from(e))?;
        Ok(HostsLock { _lock: l })
    }
    #[cfg(not(unix))]
    {
        Ok(HostsLock {})
    }
}

/// How a write landed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteMode {
    /// temp file + fsync + rename
    Renamed,
    /// the rename failed with EBUSY/EXDEV (a bind-mounted `/etc/hosts` in a container or WSL):
    /// rewritten in place under the same lock; the backup covers it
    InPlace,
}

fn busy_or_cross_device(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::ResourceBusy | io::ErrorKind::CrossesDevices) || matches!(e.raw_os_error(), Some(16) | Some(18))
}

/// Atomic write: a temp file next to `path` (`/etc` in production), mode 0644, owner root:root
/// when we are root, fsync, rename; EBUSY/EXDEV → in-place rewrite.
pub fn write_atomic(path: &Path, text: &str, rename: RenameFn) -> io::Result<WriteMode> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("hosts");
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = dir.join(format!(".{}.beskar-{}-{}", base, std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let res = (|| -> io::Result<()> {
            f.write_all(text.as_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
                if crate::sys::is_root() {
                    std::os::unix::fs::fchown(&f, Some(0), Some(0))?;
                }
            }
            f.sync_all()
        })();
        if let Err(e) = res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    match rename(&tmp, path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(WriteMode::Renamed)
        }
        Err(e) if busy_or_cross_device(&e) => {
            let _ = std::fs::remove_file(&tmp);
            let mut f = std::fs::OpenOptions::new().write(true).truncate(true).open(path)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            Ok(WriteMode::InPlace)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Copy `hosts_path` to `<backup_dir>/hosts.<ts>` and keep the newest `max`. `None` when there is
/// no file to back up.
pub fn backup(cfg: &HostsConfig, max: usize) -> io::Result<Option<PathBuf>> {
    if !cfg.hosts_path.exists() {
        return Ok(None);
    }
    std::fs::create_dir_all(&cfg.backup_dir)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let mut dst = cfg.backup_dir.join(format!("hosts.{:012}.{:09}", now.as_secs(), now.subsec_nanos()));
    let mut n = 0;
    while dst.exists() {
        n += 1;
        dst = cfg.backup_dir.join(format!("hosts.{:012}.{:09}-{}", now.as_secs(), now.subsec_nanos(), n));
    }
    std::fs::copy(&cfg.hosts_path, &dst)?;
    let mut all: Vec<PathBuf> = std::fs::read_dir(&cfg.backup_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("hosts.")))
        .collect();
    all.sort();
    let excess = all.len().saturating_sub(max.max(1));
    for p in all.into_iter().take(excess) {
        let _ = std::fs::remove_file(p);
    }
    Ok(Some(dst))
}

/// What `beskar hosts --clean` removes (never another store's block).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CleanTarget {
    /// one block of one store (`--clean --engagement <id>`)
    Block(BlockKey),
    /// every block of this store, and every old unkeyed block whose store nobody can tell
    /// (`--clean --all`); other stores' blocks stay
    StoreAndLegacy(String),
}

/// Remove blocks under the lock (backup first). Returns the blocks that went; the file is not
/// touched when there was nothing to remove.
pub fn clean(cfg: &HostsConfig, target: CleanTarget, rename: RenameFn, max_backups: usize) -> io::Result<Vec<BlockKey>> {
    let _g = lock(&cfg.lock_path)?;
    let mut f = read_file(&cfg.hosts_path)?;
    let removed = match &target {
        CleanTarget::Block(k) => {
            if f.remove_block(k) {
                vec![k.clone()]
            } else {
                Vec::new()
            }
        }
        CleanTarget::StoreAndLegacy(store) => f.remove_blocks(|k| k.store.as_deref().is_none_or(|s| s == store)),
    };
    if !removed.is_empty() {
        backup(cfg, max_backups)?;
        write_atomic(&cfg.hosts_path, &f.render(), rename)?;
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------------------------
// The actor
// ---------------------------------------------------------------------------------------------

/// Names asked at the same time, how long one round of them may take, how long an answer counts, and
/// how many failures in a row mean the resolver itself is down.
const LOOKUPS_AT_ONCE: usize = 32;
const LOOKUP_ROUND: Duration = Duration::from_secs(10);
const LOOKUP_KEEP: Duration = Duration::from_secs(60);
const LOOKUPS_DEAD: usize = 3;

enum HostsMsg {
    Warm(i64, Vec<(String, IpAddr)>, oneshot::Sender<HostsReply>),
    Req(HostsReq, oneshot::Sender<HostsReply>),
    Policy(i64, Box<HostsPolicy>, oneshot::Sender<HostsReply>),
}

enum HostsReply {
    Outcome(HostsOutcome),
    Entries(Vec<(IpAddr, String)>),
    Done,
}

/// Handle to the actor. Cheap to clone.
#[derive(Clone, Debug)]
pub struct HostsHandle {
    tx: mpsc::Sender<HostsMsg>,
}

impl fmt::Debug for HostsMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostsMsg::Req(r, _) => write!(f, "Req({:?})", r),
            HostsMsg::Policy(e, _, _) => write!(f, "Policy({})", e),
            HostsMsg::Warm(e, n, _) => write!(f, "Warm({}, {} names)", e, n.len()),
        }
    }
}

impl HostsHandle {
    /// Start the actor with the production options (operator resolver, engagement locks, root
    /// required).
    pub fn spawn(cfg: HostsConfig) -> HostsHandle {
        HostsHandle::spawn_with(cfg, HostsOptions::system())
    }

    /// Start the actor with injected options (tests, fake-tool runs).
    pub fn spawn_with(cfg: HostsConfig, opts: HostsOptions) -> HostsHandle {
        let (tx, rx) = mpsc::channel(64);
        let store = opts.locks.store();
        let actor = Actor { cfg, opts, store, policies: HashMap::new(), backed_up: false, answers: HashMap::new(), failures: 0 };
        let spawned = std::thread::Builder::new().name("beskar-hosts".into()).spawn(move || match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt.block_on(actor.run(rx)),
            Err(e) => tracing::error!(error = %e, "hosts actor: no runtime; every request answers Closed"),
        });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "hosts actor: cannot start its thread; every request answers Closed");
        }
        HostsHandle { tx }
    }

    /// `Ensure`, `Remove` or `Clean`, awaited before name-based claims.
    /// For `Remove`/`Clean`, `Written` means the file changed and `AlreadyResolves` that there was
    /// nothing to remove. `List` answers `AlreadyResolves`; use `list` for the entries.
    pub async fn request(&self, req: HostsReq) -> Result<HostsOutcome, HostsError> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(HostsMsg::Req(req, tx)).await.map_err(|_| HostsError::Closed)?;
        match rx.await.map_err(|_| HostsError::Closed)? {
            HostsReply::Outcome(o) => Ok(o),
            HostsReply::Entries(_) | HostsReply::Done => Ok(HostsOutcome::AlreadyResolves),
        }
    }

    /// `List`: the `(ip, name)` lines of this engagement's block (`beskar hosts`).
    pub async fn list(&self, eng: i64) -> Result<Vec<(IpAddr, String)>, HostsError> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(HostsMsg::Req(HostsReq::List { eng }, tx)).await.map_err(|_| HostsError::Closed)?;
        match rx.await.map_err(|_| HostsError::Closed)? {
            HostsReply::Entries(v) => Ok(v),
            _ => Ok(Vec::new()),
        }
    }

    /// Look up everything the coming `Ensure`s will ask the operator's resolver, together and within
    /// [`LOOKUP_ROUND`]: one slow or dead resolver must not hold the hunt once per name.
    pub async fn warm(&self, eng: i64, names: Vec<(String, IpAddr)>) -> Result<(), HostsError> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(HostsMsg::Warm(eng, names, tx)).await.map_err(|_| HostsError::Closed)?;
        rx.await.map_err(|_| HostsError::Closed).map(|_| ())
    }

    /// Replace the engagement's policy (`ScopeEngine::hosts_policy`), before any `Ensure` and
    /// after every re-classification.
    pub async fn set_policy(&self, eng: i64, policy: HostsPolicy) -> Result<(), HostsError> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(HostsMsg::Policy(eng, Box::new(policy), tx)).await.map_err(|_| HostsError::Closed)?;
        rx.await.map_err(|_| HostsError::Closed).map(|_| ())
    }
}

struct Actor {
    cfg: HostsConfig,
    opts: HostsOptions,
    /// the store this hunt's engagement ids belong to; every block it writes or removes
    /// is `(store, eng)`
    store: Option<String>,
    policies: HashMap<i64, HostsPolicy>,
    /// one backup before the first edit of this hunt
    backed_up: bool,
    /// the operator's resolver's answers from the last [`LOOKUP_KEEP`]
    answers: HashMap<String, (Instant, Lookup)>,
    /// lookups that failed in a row
    failures: usize,
}

impl Actor {
    async fn run(mut self, mut rx: mpsc::Receiver<HostsMsg>) {
        while let Some(msg) = rx.recv().await {
            match msg {
                HostsMsg::Policy(eng, p, reply) => {
                    self.policies.insert(eng, *p);
                    let _ = reply.send(HostsReply::Done);
                }
                HostsMsg::Warm(eng, names, reply) => {
                    self.warm(eng, names).await;
                    let _ = reply.send(HostsReply::Done);
                }
                HostsMsg::Req(req, reply) => {
                    let r = match req {
                        HostsReq::Ensure { eng, ip, name, .. } => HostsReply::Outcome(self.ensure(eng, ip, &name).await),
                        HostsReq::Remove { eng, name } => HostsReply::Outcome(self.remove(eng, &name).await),
                        HostsReq::Clean { eng } => HostsReply::Outcome(self.clean(eng).await),
                        HostsReq::List { eng } => HostsReply::Entries(read_file(&self.cfg.hosts_path).map(|f| f.entries_of(&self.key(eng))).unwrap_or_default()),
                    };
                    let _ = reply.send(r);
                }
            }
        }
    }

    async fn emit(&self, eng: i64, added: Vec<(IpAddr, String)>, removed: Vec<String>, conflicts: Vec<(String, String)>) {
        tracing::info!(engagement = eng, ?added, ?removed, ?conflicts, "hosts file");
        if let Some(s) = &self.opts.sink {
            s.emit(EngineEvent::HostsFileChanged { engagement: eng, added, removed, conflicts }).await;
        }
    }

    /// May `Ensure` ask the resolver about this name (rules 2, 3 and 5)?
    fn asks_about(policy: &HostsPolicy, name: &str, ip: IpAddr) -> bool {
        let Ok(name) = validate::hostname_hosts(name, false) else { return false };
        let known = org::registrable_domain(&name).is_some_and(|r| policy.registrable_domains.contains(&r)) || policy.to_confirm.contains(&(name.clone(), ip));
        known && !policy.offline && !(Denylist { extra: policy.extra_denylist.clone() }).blocks(&name)
    }

    async fn warm(&mut self, eng: i64, names: Vec<(String, IpAddr)>) {
        let Some(policy) = self.policies.get(&eng) else { return };
        self.answers.retain(|_, (at, _)| at.elapsed() < LOOKUP_KEEP);
        let mut ask: BTreeSet<String> = names.into_iter().filter(|(n, ip)| Self::asks_about(policy, n, ip.to_canonical())).map(|(n, _)| n.trim_end_matches('.').to_ascii_lowercase()).collect();
        ask.retain(|n| !self.answers.contains_key(n));
        let end = tokio::time::Instant::now() + LOOKUP_ROUND;
        let mut todo = ask.into_iter();
        let mut open: BTreeSet<String> = BTreeSet::new();
        let mut set = tokio::task::JoinSet::new();
        self.failures = 0;
        while self.failures < LOOKUPS_DEAD {
            while set.len() < LOOKUPS_AT_ONCE {
                let Some(n) = todo.next() else { break };
                open.insert(n.clone());
                let r = self.opts.resolver.clone();
                set.spawn(async move { (r.lookup(&n).await, n) });
            }
            match tokio::time::timeout_at(end, set.join_next()).await {
                Ok(Some(Ok((l, n)))) => {
                    open.remove(&n);
                    self.keep(n, l);
                }
                Ok(Some(Err(_))) => {}
                Ok(None) | Err(_) => break,
            }
        }
        // the rest counts as unanswered for now, so nobody waits for it one by one
        for n in open.into_iter().chain(todo) {
            self.answers.insert(n, (Instant::now(), Lookup::Unavailable("no answer in time".into())));
        }
    }

    fn keep(&mut self, name: String, l: Lookup) {
        self.failures = if matches!(l, Lookup::Unavailable(_)) { self.failures + 1 } else { 0 };
        self.answers.insert(name, (Instant::now(), l));
    }

    /// The operator's resolver's answer, at most [`LOOKUP_KEEP`] old.
    async fn lookup(&mut self, name: &str) -> Lookup {
        if let Some((_, l)) = self.answers.get(name).filter(|(at, _)| at.elapsed() < LOOKUP_KEEP) {
            return l.clone();
        }
        let l = self.opts.resolver.lookup(name).await;
        self.keep(name.to_string(), l.clone());
        l
    }

    /// This store's block for `eng`.
    fn key(&self, eng: i64) -> BlockKey {
        BlockKey::new(self.store.clone(), eng)
    }

    fn root_ok(&self) -> bool {
        !self.opts.require_root || crate::sys::is_root()
    }

    /// Local half of the already-mapped check: the name already maps to this IP on a manual line or in
    /// this engagement's own block, or a manual line maps it elsewhere.
    ///
    /// The same IP in **another** beskar block (another store, or another engagement) does not
    /// count: its owner may clean it at any moment, and the names this hunt relied on would stop
    /// resolving mid-run. Such a name gets a line in this block too; two lines with the same IP
    /// resolve the same.
    fn local_check(file: &HostsFile, own: &BlockKey, ip: IpAddr, name: &str) -> Option<HostsOutcome> {
        let owners = file.owners(name);
        if owners.iter().any(|(i, o)| *i == ip && (*o == Owner::Manual || matches!(o, Owner::Block(k) if k == own))) {
            return Some(HostsOutcome::AlreadyResolves);
        }
        owners.iter().find(|(_, o)| *o == Owner::Manual).map(|(i, _)| HostsOutcome::Conflict { existing: *i, source: ConflictSource::ManualLine })
    }

    async fn ensure(&mut self, eng: i64, ip: IpAddr, raw: &str) -> HostsOutcome {
        let ip = ip.to_canonical();
        let out = self.ensure_inner(eng, ip, raw).await;
        let name = raw.trim_end_matches('.').to_ascii_lowercase();
        match &out {
            HostsOutcome::Written | HostsOutcome::Moved { .. } => self.emit(eng, vec![(ip, name)], Vec::new(), Vec::new()).await,
            HostsOutcome::Conflict { existing, source } => self.emit(eng, Vec::new(), Vec::new(), vec![(name, format!("{:?} → {}", source, existing))]).await,
            _ => {}
        }
        out
    }

    async fn ensure_inner(&mut self, eng: i64, ip: IpAddr, raw: &str) -> HostsOutcome {
        use HostsOutcome::*;
        // 1. strict LDH, A-label
        let Ok(name) = validate::hostname_hosts(raw, false) else { return Rejected(Rejection::Grammar) };
        let Some(reg) = org::registrable_domain(&name).filter(|_| !org::is_public_suffix(&name)) else {
            return Rejected(Rejection::PublicName);
        };
        let Some(policy) = self.policies.get(&eng).cloned() else { return Rejected(Rejection::NotSeedOrg) };
        // 2. seed-bound; an explicit wildcard alone is not enough
        if !policy.registrable_domains.contains(&reg) {
            // a redirect to another public domain: only the lookup counts, nothing is written
            if Self::asks_about(&policy, &name, ip) && matches!(self.lookup(&name).await, Lookup::Addrs(a) if a.iter().any(|x| x.to_canonical() == ip)) {
                return AlreadyResolves;
            }
            return Rejected(Rejection::NotSeedOrg);
        }
        // never beskar's own infrastructure, even when explicitly in scope
        if (Denylist { extra: policy.extra_denylist.clone() }).blocks(&name) {
            return Rejected(Rejection::Denylisted);
        }
        // 4. the fact and its IP are InScope
        if !policy.in_scope.contains(&(name.clone(), ip)) {
            return Rejected(Rejection::NotInScope);
        }
        // 6, local half
        match read_file(&self.cfg.hosts_path) {
            Ok(f) => {
                if let Some(o) = Self::local_check(&f, &self.key(eng), ip, &name) {
                    return o;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, path = %self.cfg.hosts_path.display(), "cannot read the hosts file; pinning");
                return NoRoot;
            }
        }
        if !self.root_ok() {
            return NoRoot;
        }
        // reserved suffixes and the operator's own resolver domains
        let lab = generic::is_lab_suffix(&name);
        if !lab && !policy.approved_exceptions.contains(&name) {
            let chained = policy.chain_domains.iter().any(|d| generic::under(&name, d));
            if generic::is_reserved_suffix(&name) && !chained {
                return HeldForApproval(HoldReason::ReservedSuffix);
            }
            if policy.resolver_domains.iter().any(|d| name != *d && generic::under(&name, d)) && !chained {
                return HeldForApproval(HoldReason::OperatorResolverDomain);
            }
        }
        // 5. never override the operator's DNS; never fail open
        if policy.offline {
            if !lab {
                return Rejected(Rejection::PublicLookupUnavailable);
            }
        } else {
            match self.lookup(&name).await {
                Lookup::Addrs(a) if a.iter().any(|x| x.to_canonical() == ip) => return AlreadyResolves,
                Lookup::Addrs(a) if !a.is_empty() => {
                    let source = if org::is_public_name(&name) { ConflictSource::PublicDns } else { ConflictSource::OperatorDns };
                    return Conflict { existing: a[0].to_canonical(), source };
                }
                Lookup::Addrs(_) | Lookup::NoRecords => {}
                Lookup::Unavailable(why) => {
                    if !lab {
                        tracing::info!(name = %name, why = %why, "operator resolver unavailable; pinning");
                        return Rejected(Rejection::PublicLookupUnavailable);
                    }
                }
            }
        }
        // 6 + write, under the lock
        match self.write_locked(eng, ip, &name) {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, path = %self.cfg.hosts_path.display(), "cannot write the hosts file; pinning");
                NoRoot
            }
        }
    }

    fn backup_once(&mut self) -> io::Result<()> {
        if !self.backed_up {
            backup(&self.cfg, self.opts.max_backups)?;
            self.backed_up = true;
        }
        Ok(())
    }

    fn write_locked(&mut self, eng: i64, ip: IpAddr, name: &str) -> io::Result<HostsOutcome> {
        let _g = lock(&self.cfg.lock_path)?;
        let mut file = read_file(&self.cfg.hosts_path)?;
        let own = self.key(eng);
        if let Some(o) = Self::local_check(&file, &own, ip, name) {
            return Ok(o);
        }
        let mut moved = Vec::new();
        for (other_ip, owner) in file.owners(name) {
            if let Owner::Block(k) = owner {
                if k == own {
                    continue; // our own stale line: replaced below
                }
                if other_ip == ip {
                    continue; // the same address in another block: left there, ours added
                }
                // only this store can tell whether one of its engagements is running;
                // another store's block, or an old unkeyed one, is never touched
                if k.store != self.store || self.opts.locks.is_running(k.eng) {
                    if k.store != self.store {
                        tracing::warn!(name, block = %k, "hosts: the name is in another store's block (or an old unattributed one); left alone");
                    }
                    return Ok(HostsOutcome::Conflict { existing: other_ip, source: ConflictSource::OtherRunningEngagement(k.eng) });
                }
                moved.push(k);
            }
        }
        for k in &moved {
            file.remove_name(k, name);
            tracing::info!(name, from = k.eng, to = eng, "hosts: moved a name out of a stopped engagement's block");
        }
        file.insert(&own, ip, name);
        self.backup_once()?;
        write_atomic(&self.cfg.hosts_path, &file.render(), self.opts.rename)?;
        Ok(match moved.first() {
            Some(k) => HostsOutcome::Moved { from_eng: k.eng },
            None => HostsOutcome::Written,
        })
    }

    async fn remove(&mut self, eng: i64, raw: &str) -> HostsOutcome {
        if !self.root_ok() {
            return HostsOutcome::NoRoot;
        }
        let name = raw.trim_end_matches('.').to_ascii_lowercase();
        let res = (|| -> io::Result<bool> {
            let _g = lock(&self.cfg.lock_path)?;
            let mut file = read_file(&self.cfg.hosts_path)?;
            if !file.remove_name(&self.key(eng), &name) {
                return Ok(false);
            }
            self.backup_once()?;
            write_atomic(&self.cfg.hosts_path, &file.render(), self.opts.rename)?;
            Ok(true)
        })();
        match res {
            Ok(true) => {
                self.emit(eng, Vec::new(), vec![name], Vec::new()).await;
                HostsOutcome::Written
            }
            Ok(false) => HostsOutcome::AlreadyResolves,
            Err(e) => {
                tracing::warn!(error = %e, "cannot edit the hosts file");
                HostsOutcome::NoRoot
            }
        }
    }

    async fn clean(&mut self, eng: i64) -> HostsOutcome {
        if !self.root_ok() {
            return HostsOutcome::NoRoot;
        }
        let key = self.key(eng);
        let names: Vec<String> = read_file(&self.cfg.hosts_path).map(|f| f.entries_of(&key).into_iter().map(|(_, n)| n).collect()).unwrap_or_default();
        match clean(&self.cfg, CleanTarget::Block(key), self.opts.rename, self.opts.max_backups) {
            Ok(v) if v.is_empty() => HostsOutcome::AlreadyResolves,
            Ok(_) => {
                self.emit(eng, Vec::new(), names, Vec::new()).await;
                HostsOutcome::Written
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot clean the hosts file");
                HostsOutcome::NoRoot
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::test::TestSink;

    const MANUAL: &str = "127.0.0.1\tlocalhost\n127.0.1.1\tkali\n::1\t\tlocalhost ip6-localhost ip6-loopback\n10.10.10.5 manual.htb # added by hand\n";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    struct T {
        _dir: tempfile::TempDir,
        cfg: HostsConfig,
    }

    fn temp(content: &str) -> T {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HostsConfig { hosts_path: dir.path().join("etc/hosts"), lock_path: dir.path().join("run/beskar-hosts.lock"), backup_dir: dir.path().join("var/lib/beskar/hosts-backups") };
        std::fs::create_dir_all(cfg.hosts_path.parent().unwrap()).unwrap();
        std::fs::write(&cfg.hosts_path, content).unwrap();
        T { _dir: dir, cfg }
    }

    fn opts(resolver: StaticResolver, running: &[i64]) -> HostsOptions {
        HostsOptions { resolver: Arc::new(resolver), locks: Arc::new(StaticLocks(running.iter().copied().collect())), require_root: false, sink: None, rename: std_rename, max_backups: 10 }
    }

    /// A policy where `names` are InScope on `ip` and their registrable domains are the org's.
    fn policy(ip_s: &str, names: &[&str]) -> HostsPolicy {
        let mut p = HostsPolicy::default();
        for n in names {
            p.registrable_domains.extend(org::registrable_domain(n));
            p.in_scope.insert((n.to_string(), ip(ip_s)));
        }
        p
    }

    async fn ensure(h: &HostsHandle, eng: i64, ip_s: &str, name: &str) -> HostsOutcome {
        h.request(HostsReq::Ensure { eng, ip: ip(ip_s), name: name.into(), fact_id: 1 }).await.unwrap()
    }

    fn text(t: &T) -> String {
        std::fs::read_to_string(&t.cfg.hosts_path).unwrap()
    }

    #[test]
    fn file_model_round_trips_and_keeps_manual_lines() {
        let src = format!("{}# >>> beskar:3 >>>\n10.129.1.1 old.htb\n# <<< beskar <<<\n# >>> beskar:x >>>\ntrailing comment\n", MANUAL);
        let f = HostsFile::parse(&src);
        assert_eq!(f.render(), src, "parse/render is byte-identical");
        assert_eq!(f.blocks().keys().cloned().collect::<Vec<_>>(), vec![BlockKey::legacy(3)], "a malformed marker is text");
        assert_eq!(f.owners("manual.htb"), vec![(ip("10.10.10.5"), Owner::Manual)]);
        assert_eq!(f.owners("old.htb"), vec![(ip("10.129.1.1"), Owner::Block(BlockKey::legacy(3)))]);
        // the store-keyed marker; anything that is not exactly 12 lowercase hex and an id is text
        let src = format!("{}# >>> beskar:0123456789ab:1 >>>\n172.30.77.70 www.anvilworks.lab\n# <<< beskar <<<\n# >>> beskar:0123456789AB:1 >>>\n# >>> beskar:0123456789a:1 >>>\n# >>> beskar:0123456789ab:x >>>\n# >>> beskar:0123456789ab:1:2 >>>\n", MANUAL);
        let f = HostsFile::parse(&src);
        assert_eq!(f.render(), src);
        let k = BlockKey::new(Some("0123456789ab".into()), 1);
        assert_eq!(f.blocks().keys().cloned().collect::<Vec<_>>(), vec![k.clone()]);
        assert_eq!(f.owners("www.anvilworks.lab"), vec![(ip("172.30.77.70"), Owner::Block(k))]);
        // an unterminated block is left alone
        let src = "1.2.3.4 a.b\n# >>> beskar:5 >>>\n10.0.0.1 x.htb\n";
        assert_eq!(HostsFile::parse(src).render(), src);
        assert!(HostsFile::parse(src).blocks().is_empty());
        assert_eq!(HostsFile::parse("").render(), "");
        assert_eq!(HostsFile::parse("no-newline").render(), "no-newline");
    }

    #[test]
    fn block_format_is_exact() {
        let mut f = HostsFile::parse(MANUAL);
        for n in ["box.htb", "www.box.htb", "dev.box.htb"] {
            f.insert(&BlockKey::legacy(7), ip("10.129.100.177"), n);
        }
        let want = format!("{}# >>> beskar:7 >>>\n10.129.100.177 box.htb www.box.htb dev.box.htb\n# <<< beskar <<<\n", MANUAL);
        assert_eq!(f.render(), want);
        // one IP per name: re-pointing a name moves it
        f.insert(&BlockKey::legacy(7), ip("10.129.100.178"), "dev.box.htb");
        assert_eq!(f.entries(7), vec![(ip("10.129.100.177"), "box.htb".into()), (ip("10.129.100.177"), "www.box.htb".into()), (ip("10.129.100.178"), "dev.box.htb".into())]);
        // removing every name drops the block and its markers
        for n in ["box.htb", "www.box.htb", "dev.box.htb"] {
            f.remove_name(&BlockKey::legacy(7), n);
        }
        assert_eq!(f.render(), MANUAL);
    }

    #[tokio::test]
    async fn box_htb_observed_on_the_seed_is_written() {
        let t = temp(MANUAL);
        let h = HostsHandle::spawn_with(t.cfg.clone(), opts(StaticResolver::new(), &[]));
        h.set_policy(7, policy("10.129.100.177", &["box.htb", "dev.box.htb"])).await.unwrap();
        assert_eq!(ensure(&h, 7, "10.129.100.177", "box.htb").await, HostsOutcome::Written);
        assert_eq!(ensure(&h, 7, "10.129.100.177", "dev.box.htb").await, HostsOutcome::Written);
        assert_eq!(ensure(&h, 7, "10.129.100.177", "box.htb").await, HostsOutcome::AlreadyResolves, "no duplicates");
        assert_eq!(text(&t), format!("{}# >>> beskar:7 >>>\n10.129.100.177 box.htb dev.box.htb\n# <<< beskar <<<\n", MANUAL));
        assert_eq!(h.list(7).await.unwrap(), vec![(ip("10.129.100.177"), "box.htb".into()), (ip("10.129.100.177"), "dev.box.htb".into())]);
        // no temp files left next to the hosts file
        let left: Vec<_> = std::fs::read_dir(t.cfg.hosts_path.parent().unwrap()).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left.len(), 1, "{:?}", left);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&t.cfg.hosts_path).unwrap().permissions().mode() & 0o777, 0o644);
        }
    }

    #[tokio::test]
    async fn rule_1_grammar() {
        let t = temp(MANUAL);
        let h = HostsHandle::spawn_with(t.cfg.clone(), opts(StaticResolver::new(), &[]));
        h.set_policy(7, policy("10.129.100.177", &["box.htb"])).await.unwrap();
        for bad in ["bad_name.box.htb", "box.htb\n10.0.0.1 evil.htb", "box.htb evil.htb", "#box.htb", "box", ""] {
            assert_eq!(ensure(&h, 7, "10.129.100.177", bad).await, HostsOutcome::Rejected(Rejection::Grammar), "{:?}", bad);
        }
        assert_eq!(ensure(&h, 7, "10.129.100.177", "com").await, HostsOutcome::Rejected(Rejection::Grammar), "single label");
        assert_eq!(ensure(&h, 7, "10.129.100.177", "co.uk").await, HostsOutcome::Rejected(Rejection::PublicName));
        assert_eq!(text(&t), MANUAL);
    }

    #[tokio::test]
    async fn rules_2_3_4_seed_org_denylist_scope() {
        let t = temp(MANUAL);
        let h = HostsHandle::spawn_with(t.cfg.clone(), opts(StaticResolver::new(), &[]));
        // no policy yet: nothing is seed-bound
        assert_eq!(ensure(&h, 7, "10.129.100.177", "box.htb").await, HostsOutcome::Rejected(Rejection::NotSeedOrg));
        let mut p = policy("10.129.100.177", &["box.htb"]);
        // InScope through an explicit wildcard, but not seed-bound: rule 2 refuses
        p.in_scope.insert(("www.acme.com".into(), ip("10.129.100.177")));
        // github.com explicitly in scope and even seed-bound: the denylist still refuses
        p.registrable_domains.insert("github.com".into());
        p.in_scope.insert(("gist.github.com".into(), ip("10.129.100.177")));
        p.registrable_domains.insert("llm-vendor.io".into());
        p.extra_denylist.insert("llm-vendor.io".into());
        p.in_scope.insert(("api.llm-vendor.io".into(), ip("10.129.100.177")));
        h.set_policy(7, p).await.unwrap();
        assert_eq!(ensure(&h, 7, "10.129.100.177", "www.acme.com").await, HostsOutcome::Rejected(Rejection::NotSeedOrg));
        assert_eq!(ensure(&h, 7, "10.129.100.177", "gist.github.com").await, HostsOutcome::Rejected(Rejection::Denylisted));
        assert_eq!(ensure(&h, 7, "10.129.100.177", "api.llm-vendor.io").await, HostsOutcome::Rejected(Rejection::Denylisted));
        // rule 4: the pair must be InScope
        assert_eq!(ensure(&h, 7, "10.129.100.99", "box.htb").await, HostsOutcome::Rejected(Rejection::NotInScope));
        assert_eq!(ensure(&h, 7, "10.129.100.177", "other.box.htb").await, HostsOutcome::Rejected(Rejection::NotInScope));
        assert_eq!(text(&t), MANUAL);
    }

    #[tokio::test]
    async fn rule_5_operator_dns_is_never_overridden() {
        let t = temp(MANUAL);
        let r = StaticResolver::new()
            .answer("app.corp-dev.lab", Lookup::Addrs(vec![ip("10.44.0.50")]))
            .answer("www.client.com", Lookup::Addrs(vec![ip("93.184.215.14")]))
            .answer("same.forge.lab", Lookup::Addrs(vec![ip("172.30.77.10")]))
            .answer("slow.forge.lab", Lookup::Unavailable("timed out".into()))
            .answer("broken.forge.lab", Lookup::Unavailable("SERVFAIL".into()))
            .answer("dc.box.htb", Lookup::Unavailable("timed out".into()));
        let probe = r.clone();
        let h = HostsHandle::spawn_with(t.cfg.clone(), opts(r, &[]));
        let mut p = policy("172.30.77.10", &["app.corp-dev.lab", "same.forge.lab", "slow.forge.lab", "broken.forge.lab", "gw.forge.lab"]);
        p.registrable_domains.insert("client.com".into());
        p.in_scope.insert(("www.client.com".into(), ip("172.30.77.10")));
        p.registrable_domains.insert("box.htb".into());
        p.in_scope.insert(("dc.box.htb".into(), ip("172.30.77.10")));
        h.set_policy(7, p).await.unwrap();
        // the operator's own internal DNS answers differently
        assert_eq!(ensure(&h, 7, "172.30.77.10", "app.corp-dev.lab").await, HostsOutcome::Conflict { existing: ip("10.44.0.50"), source: ConflictSource::OperatorDns });
        // a real public name
        assert_eq!(ensure(&h, 7, "172.30.77.10", "www.client.com").await, HostsOutcome::Conflict { existing: ip("93.184.215.14"), source: ConflictSource::PublicDns });
        // the same IP: nothing to do
        assert_eq!(ensure(&h, 7, "172.30.77.10", "same.forge.lab").await, HostsOutcome::AlreadyResolves);
        // timeout / SERVFAIL never fail open …
        assert_eq!(ensure(&h, 7, "172.30.77.10", "slow.forge.lab").await, HostsOutcome::Rejected(Rejection::PublicLookupUnavailable));
        assert_eq!(ensure(&h, 7, "172.30.77.10", "broken.forge.lab").await, HostsOutcome::Rejected(Rejection::PublicLookupUnavailable));
        // … but a lab-suffix name is still written
        assert_eq!(ensure(&h, 7, "172.30.77.10", "dc.box.htb").await, HostsOutcome::Written);
        // NXDOMAIN / NODATA: writable
        assert_eq!(ensure(&h, 7, "172.30.77.10", "gw.forge.lab").await, HostsOutcome::Written);
        assert_eq!(text(&t), format!("{}# >>> beskar:7 >>>\n172.30.77.10 dc.box.htb gw.forge.lab\n# <<< beskar <<<\n", MANUAL));
        assert!(probe.asked().iter().all(|n| !n.contains("manual")), "only candidate names are asked");
    }

    #[tokio::test]
    async fn rule_5_offline_writes_only_lab_suffixes() {
        let t = temp(MANUAL);
        let r = StaticResolver::new();
        let probe = r.clone();
        let h = HostsHandle::spawn_with(t.cfg.clone(), opts(r, &[]));
        let mut p = policy("10.129.100.177", &["box.htb", "gw.forge.lab"]);
        p.offline = true;
        h.set_policy(7, p).await.unwrap();
        assert_eq!(ensure(&h, 7, "10.129.100.177", "gw.forge.lab").await, HostsOutcome::Rejected(Rejection::PublicLookupUnavailable));
        assert_eq!(ensure(&h, 7, "10.129.100.177", "box.htb").await, HostsOutcome::Written);
        assert!(probe.asked().is_empty(), "--offline asks nothing");
    }

    #[tokio::test]
    async fn rule_6_conflicts_moves_and_running_engagements() {
        let start = format!("{}# >>> beskar:3 >>>\n10.129.1.1 reused.htb\n# <<< beskar <<<\n# >>> beskar:4 >>>\n10.129.1.2 live.htb\n# <<< beskar <<<\n", MANUAL);
        let t = temp(&start);
        let h = HostsHandle::spawn_with(t.cfg.clone(), opts(StaticResolver::new(), &[4]));
        let mut p = policy("10.129.100.177", &["manual.htb", "reused.htb", "live.htb"]);
        p.registrable_domains.insert("localhost.htb".into());
        p.in_scope.insert(("manual.htb".into(), ip("10.10.10.5")));
        h.set_policy(7, p).await.unwrap();
        // the same IP on a manual line: already resolves, nothing written
        assert_eq!(ensure(&h, 7, "10.10.10.5", "manual.htb").await, HostsOutcome::AlreadyResolves);
        // another IP on a manual line: glibc returns the first match, so never append
        assert_eq!(ensure(&h, 7, "10.129.100.177", "manual.htb").await, HostsOutcome::Conflict { existing: ip("10.10.10.5"), source: ConflictSource::ManualLine });
        // a running engagement's block: pinned, not moved
        assert_eq!(ensure(&h, 7, "10.129.100.177", "live.htb").await, HostsOutcome::Conflict { existing: ip("10.129.1.2"), source: ConflictSource::OtherRunningEngagement(4) });
        assert_eq!(text(&t), start, "nothing written so far");
        // a stopped engagement's block (HTB reuses names after a reset): moved into ours
        assert_eq!(ensure(&h, 7, "10.129.100.177", "reused.htb").await, HostsOutcome::Moved { from_eng: 3 });
        let after = text(&t);
        assert!(!after.contains("# >>> beskar:3 >>>"), "the emptied block went with its markers:\n{}", after);
        assert!(after.contains("# >>> beskar:4 >>>\n10.129.1.2 live.htb\n# <<< beskar <<<"));
        assert!(after.ends_with("# >>> beskar:7 >>>\n10.129.100.177 reused.htb\n# <<< beskar <<<\n"));
    }

    #[tokio::test]
    async fn rule_7_reserved_and_operator_suffixes() {
        let t = temp(MANUAL);
        let h = HostsHandle::spawn_with(t.cfg.clone(), opts(StaticResolver::new(), &[]));
        let mut p = policy("10.129.100.177", &["intranet.corp", "dc01.corp.local", "sso.acme-ops.com", "box.htb", "printer.home.arpa"]);
        p.resolver_domains.insert("acme-ops.com".into());
        p.resolver_domains.insert("home.arpa".into());
        // the NTLM domain of the seed is corp.local (non-SAN), so names under it may be written
        p.chain_domains.insert("corp.local".into());
        h.set_policy(7, p.clone()).await.unwrap();
        // a hostile cert SAN `intranet.corp` is held
        assert_eq!(ensure(&h, 7, "10.129.100.177", "intranet.corp").await, HostsOutcome::HeldForApproval(HoldReason::ReservedSuffix));
        assert_eq!(ensure(&h, 7, "10.129.100.177", "printer.home.arpa").await, HostsOutcome::HeldForApproval(HoldReason::ReservedSuffix));
        // the operator's own `sso.<their domain>`
        assert_eq!(ensure(&h, 7, "10.129.100.177", "sso.acme-ops.com").await, HostsOutcome::HeldForApproval(HoldReason::OperatorResolverDomain));
        // a reserved suffix that is the seed's own AD domain
        assert_eq!(ensure(&h, 7, "10.129.100.177", "dc01.corp.local").await, HostsOutcome::Written);
        // lab suffixes carry no restriction
        assert_eq!(ensure(&h, 7, "10.129.100.177", "box.htb").await, HostsOutcome::Written);
        // a per-item HostsException approval lets the held name through rules 5 and 6
        p.approved_exceptions.insert("intranet.corp".into());
        h.set_policy(7, p).await.unwrap();
        assert_eq!(ensure(&h, 7, "10.129.100.177", "intranet.corp").await, HostsOutcome::Written);
    }

    #[tokio::test]
    async fn no_root_pins_everything() {
        let t = temp(MANUAL);
        let mut o = opts(StaticResolver::new(), &[]);
        o.require_root = true;
        let h = HostsHandle::spawn_with(t.cfg.clone(), o);
        h.set_policy(7, policy("10.129.100.177", &["box.htb"])).await.unwrap();
        let want = if crate::sys::is_root() { HostsOutcome::Written } else { HostsOutcome::NoRoot };
        assert_eq!(ensure(&h, 7, "10.129.100.177", "box.htb").await, want);
    }

    fn ebusy(_: &Path, _: &Path) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(16))
    }

    fn eperm(_: &Path, _: &Path) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "nope"))
    }

    #[tokio::test]
    async fn ebusy_falls_back_to_an_in_place_rewrite() {
        let t = temp(MANUAL);
        let mut o = opts(StaticResolver::new(), &[]);
        o.rename = ebusy;
        let h = HostsHandle::spawn_with(t.cfg.clone(), o);
        h.set_policy(7, policy("10.129.100.177", &["box.htb"])).await.unwrap();
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&t.cfg.hosts_path).unwrap());
        assert_eq!(ensure(&h, 7, "10.129.100.177", "box.htb").await, HostsOutcome::Written);
        assert_eq!(text(&t), format!("{}# >>> beskar:7 >>>\n10.129.100.177 box.htb\n# <<< beskar <<<\n", MANUAL));
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&t.cfg.hosts_path).unwrap()), inode, "same inode: rewritten in place");
        let left: Vec<_> = std::fs::read_dir(t.cfg.hosts_path.parent().unwrap()).unwrap().flatten().collect();
        assert_eq!(left.len(), 1, "the temp file is gone");
        // any other rename error fails closed (the name is pinned)
        let t2 = temp(MANUAL);
        let mut o = opts(StaticResolver::new(), &[]);
        o.rename = eperm;
        let h = HostsHandle::spawn_with(t2.cfg.clone(), o);
        h.set_policy(7, policy("10.129.100.177", &["box.htb"])).await.unwrap();
        assert_eq!(ensure(&h, 7, "10.129.100.177", "box.htb").await, HostsOutcome::NoRoot);
        assert_eq!(text(&t2), MANUAL);
    }

    #[test]
    fn backups_are_capped() {
        let t = temp(MANUAL);
        for _ in 0..13 {
            backup(&t.cfg, 10).unwrap();
        }
        let n = std::fs::read_dir(&t.cfg.backup_dir).unwrap().count();
        assert_eq!(n, 10);
        for e in std::fs::read_dir(&t.cfg.backup_dir).unwrap().flatten() {
            assert_eq!(std::fs::read_to_string(e.path()).unwrap(), MANUAL);
        }
    }

    #[tokio::test]
    async fn one_backup_before_the_first_edit_of_a_hunt() {
        let t = temp(MANUAL);
        let h = HostsHandle::spawn_with(t.cfg.clone(), opts(StaticResolver::new(), &[]));
        h.set_policy(7, policy("10.129.100.177", &["box.htb", "www.box.htb"])).await.unwrap();
        ensure(&h, 7, "10.129.100.177", "box.htb").await;
        ensure(&h, 7, "10.129.100.177", "www.box.htb").await;
        let backups: Vec<_> = std::fs::read_dir(&t.cfg.backup_dir).unwrap().flatten().collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(std::fs::read_to_string(backups[0].path()).unwrap(), MANUAL, "the backup is the pre-edit file");
    }

    #[tokio::test]
    async fn clean_removes_only_its_block_and_restores_the_file() {
        let other = "# >>> beskar:9 >>>\n10.129.9.9 nine.htb\n# <<< beskar <<<\n";
        let start = format!("{}{}", MANUAL, other);
        let t = temp(&start);
        let h = HostsHandle::spawn_with(t.cfg.clone(), opts(StaticResolver::new(), &[]));
        h.set_policy(7, policy("10.129.100.177", &["box.htb", "www.box.htb"])).await.unwrap();
        ensure(&h, 7, "10.129.100.177", "box.htb").await;
        ensure(&h, 7, "10.129.100.177", "www.box.htb").await;
        assert_ne!(text(&t), start);
        assert_eq!(h.request(HostsReq::Clean { eng: 7 }).await.unwrap(), HostsOutcome::Written);
        assert_eq!(text(&t), start, "byte-identical: only engagement 7's block went");
        assert_eq!(h.request(HostsReq::Clean { eng: 7 }).await.unwrap(), HostsOutcome::AlreadyResolves);
        // the CLI path (another process): --clean --all
        assert_eq!(clean(&t.cfg, CleanTarget::StoreAndLegacy("0123456789ab".into()), std_rename, 10).unwrap(), vec![BlockKey::legacy(9)]);
        assert_eq!(text(&t), MANUAL);
        assert_eq!(clean(&t.cfg, CleanTarget::StoreAndLegacy("0123456789ab".into()), std_rename, 10).unwrap(), Vec::<BlockKey>::new());
    }

    fn store_opts(store: &str, running: &[i64]) -> HostsOptions {
        HostsOptions { locks: Arc::new(StoreLocks { store: store.into(), running: running.iter().copied().collect() }), ..opts(StaticResolver::new(), &[]) }
    }

    /// Two data dirs both number an engagement #1. Each hunt writes, edits and cleans only its own
    /// store's block; a name in the other store's block (running or not: this store cannot tell) or in
    /// an old unkeyed block is a conflict, never moved; after both clean, the file is byte-identical to
    /// the start, and each edit was backed up.
    #[tokio::test]
    async fn two_stores_with_the_same_engagement_never_touch_each_others_blocks() {
        let old = "# >>> beskar:1 >>>\n10.129.100.177 box.htb\n# <<< beskar <<<\n";
        let start = format!("{}{}", MANUAL, old);
        let t = temp(&start);
        let (sa, sb) = ("aaaaaaaaaaaa", "bbbbbbbbbbbb");
        let a = HostsHandle::spawn_with(t.cfg.clone(), store_opts(sa, &[]));
        let b = HostsHandle::spawn_with(t.cfg.clone(), store_opts(sb, &[]));
        a.set_policy(1, policy("172.30.77.70", &["www.anvilworks.lab", "legacy.anvilworks.lab"])).await.unwrap();
        b.set_policy(1, policy("10.129.100.177", &["box.htb", "dc.box.htb"])).await.unwrap();
        assert_eq!(ensure(&a, 1, "172.30.77.70", "www.anvilworks.lab").await, HostsOutcome::Written);
        assert_eq!(ensure(&b, 1, "10.129.100.177", "dc.box.htb").await, HostsOutcome::Written);
        let both = text(&t);
        assert!(both.contains("# >>> beskar:aaaaaaaaaaaa:1 >>>\n172.30.77.70 www.anvilworks.lab\n# <<< beskar <<<"), "{}", both);
        assert!(both.contains("# >>> beskar:bbbbbbbbbbbb:1 >>>\n10.129.100.177 dc.box.htb\n# <<< beskar <<<"), "{}", both);
        // B's box.htb sits in the old unkeyed block with the same IP: B gets its own line
        // too (another block can be cleaned under a running hunt), the old block stays
        b.set_policy(1, policy("10.129.100.177", &["box.htb", "dc.box.htb"])).await.unwrap();
        assert_eq!(ensure(&b, 1, "10.129.100.177", "box.htb").await, HostsOutcome::Written);
        assert_eq!(ensure(&b, 1, "10.129.100.177", "box.htb").await, HostsOutcome::AlreadyResolves, "once");
        let both = text(&t);
        assert!(both.contains(old) && both.contains("# >>> beskar:bbbbbbbbbbbb:1 >>>\n10.129.100.177 dc.box.htb box.htb\n# <<< beskar <<<"), "{}", both);
        // another IP in the old block: a conflict, not a move
        b.set_policy(1, policy("10.129.100.178", &["box.htb"])).await.unwrap();
        assert_eq!(ensure(&b, 1, "10.129.100.178", "box.htb").await, HostsOutcome::Conflict { existing: ip("10.129.100.177"), source: ConflictSource::OtherRunningEngagement(1) });
        // A wants a name B's block holds (another IP): never moved out of B, stopped or not
        a.set_policy(1, policy("172.30.77.71", &["dc.box.htb"])).await.unwrap();
        assert_eq!(ensure(&a, 1, "172.30.77.71", "dc.box.htb").await, HostsOutcome::Conflict { existing: ip("10.129.100.177"), source: ConflictSource::OtherRunningEngagement(1) });
        assert_eq!(text(&t), both, "nothing moved");
        // list, remove and clean see only their own block
        assert_eq!(a.list(1).await.unwrap(), vec![(ip("172.30.77.70"), "www.anvilworks.lab".to_string())]);
        assert_eq!(b.request(HostsReq::Remove { eng: 1, name: "www.anvilworks.lab".into() }).await.unwrap(), HostsOutcome::AlreadyResolves);
        assert_eq!(b.request(HostsReq::Clean { eng: 1 }).await.unwrap(), HostsOutcome::Written);
        let after_b = text(&t);
        assert!(!after_b.contains("beskar:bbbbbbbbbbbb"), "{}", after_b);
        assert!(after_b.contains("beskar:aaaaaaaaaaaa:1") && !after_b.contains("beskar:bbbbbbbbbbbb:1") && after_b.contains(old), "{}", after_b);
        assert_eq!(a.request(HostsReq::Clean { eng: 1 }).await.unwrap(), HostsOutcome::Written);
        assert_eq!(text(&t), start, "byte-identical: the old block stays until --clean --all");
        // the restore: the first backup is the starting file, byte for byte (sha256 of both)
        let mut backups: Vec<PathBuf> = std::fs::read_dir(&t.cfg.backup_dir).unwrap().flatten().map(|e| e.path()).collect();
        backups.sort();
        assert!(!backups.is_empty());
        use sha2::{Digest, Sha256};
        assert_eq!(Sha256::digest(std::fs::read(&backups[0]).unwrap()), Sha256::digest(start.as_bytes()));
        // a stopped engagement of the *same* store still gives its names up (rule 6 as before)
        let c = HostsHandle::spawn_with(t.cfg.clone(), store_opts(sa, &[]));
        c.set_policy(2, policy("172.30.77.70", &["www.anvilworks.lab"])).await.unwrap();
        a.set_policy(1, policy("172.30.77.69", &["www.anvilworks.lab"])).await.unwrap();
        assert_eq!(ensure(&a, 1, "172.30.77.69", "www.anvilworks.lab").await, HostsOutcome::Written);
        assert_eq!(ensure(&c, 2, "172.30.77.70", "www.anvilworks.lab").await, HostsOutcome::Moved { from_eng: 1 });
    }

    #[tokio::test]
    async fn remove_and_events() {
        let t = temp(MANUAL);
        let sink = Arc::new(TestSink::new(false));
        let mut o = opts(StaticResolver::new().answer("taken.box.htb", Lookup::Addrs(vec![ip("10.0.0.9")])), &[]);
        o.sink = Some(sink.clone());
        let h = HostsHandle::spawn_with(t.cfg.clone(), o);
        h.set_policy(7, policy("10.129.100.177", &["box.htb", "taken.box.htb"])).await.unwrap();
        ensure(&h, 7, "10.129.100.177", "box.htb").await;
        ensure(&h, 7, "10.129.100.177", "taken.box.htb").await;
        assert_eq!(h.request(HostsReq::Remove { eng: 7, name: "box.htb".into() }).await.unwrap(), HostsOutcome::Written);
        assert_eq!(h.request(HostsReq::Remove { eng: 7, name: "box.htb".into() }).await.unwrap(), HostsOutcome::AlreadyResolves);
        assert_eq!(text(&t), MANUAL);
        let evs: Vec<EngineEvent> = sink.events().into_iter().filter(|e| matches!(e, EngineEvent::HostsFileChanged { .. })).collect();
        assert_eq!(
            evs,
            vec![
                EngineEvent::HostsFileChanged { engagement: 7, added: vec![(ip("10.129.100.177"), "box.htb".into())], removed: vec![], conflicts: vec![] },
                EngineEvent::HostsFileChanged { engagement: 7, added: vec![], removed: vec![], conflicts: vec![("taken.box.htb".into(), "OperatorDns → 10.0.0.9".into())] },
                EngineEvent::HostsFileChanged { engagement: 7, added: vec![], removed: vec!["box.htb".into()], conflicts: vec![] },
            ]
        );
    }

    /// In production a held engagement lock means "running"; a free or missing one does not.
    #[cfg(unix)]
    #[test]
    fn flock_locks_see_a_running_engagement() {
        let dir = tempfile::tempdir().unwrap();
        let locks = FlockLocks { data_dir: dir.path().to_path_buf() };
        assert!(!locks.is_running(3), "no lock file: that engagement never ran");
        let held = crate::sys::try_lock_exclusive(&crate::sched::control::lock_path(dir.path(), 3)).unwrap().expect("free");
        assert!(locks.is_running(3), "another hunt holds it");
        drop(held);
        assert!(!locks.is_running(3), "released");
    }

    #[tokio::test]
    async fn a_missing_hosts_file_is_created_and_spawn_works_without_a_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HostsConfig { hosts_path: dir.path().join("hosts"), lock_path: dir.path().join("lock"), backup_dir: dir.path().join("bk") };
        let o = opts(StaticResolver::new(), &[]);
        let cfg2 = cfg.clone();
        // spawned from a plain thread with no tokio runtime
        let h = std::thread::spawn(move || HostsHandle::spawn_with(cfg2, o)).join().unwrap();
        h.set_policy(1, policy("10.129.100.177", &["box.htb"])).await.unwrap();
        assert_eq!(ensure(&h, 1, "10.129.100.177", "box.htb").await, HostsOutcome::Written);
        assert_eq!(std::fs::read_to_string(&cfg.hosts_path).unwrap(), "# >>> beskar:1 >>>\n10.129.100.177 box.htb\n# <<< beskar <<<\n");
        assert!(!cfg.backup_dir.exists(), "nothing to back up");
    }
}

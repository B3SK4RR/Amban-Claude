//! The engagement lock and control socket. A hunt holds an exclusive `flock` on
//! `<data>/locks/engagement-<id>.lock` and listens on the `.sock` beside it (`0600`, owned by
//! `SUDO_UID`). The socket accepts exactly one message, `RELOAD_SCOPE`; anything else closes it.
//! The lock is `flock(2)`, not `fcntl`, which would never conflict with the orphan-kill probes.
use crate::event::EngineCmd;
use std::fmt;
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// The one message the control socket accepts; it becomes `EngineCmd::ReloadScope`.
pub const RELOAD_SCOPE: &[u8] = b"ReloadScope\n";

/// `<data>/locks/engagement-<id>.lock`
pub fn lock_path(data_dir: &Path, eng: i64) -> PathBuf {
    data_dir.join("locks").join(format!("engagement-{}.lock", eng))
}

/// `<data>/locks/engagement-<id>.sock`
pub fn socket_path(data_dir: &Path, eng: i64) -> PathBuf {
    data_dir.join("locks").join(format!("engagement-{}.sock", eng))
}

/// The engagement lock: an exclusive `flock` held for the hunt's lifetime and released on drop
/// (or by the kernel when the process dies, so no stale lease rows are needed).
#[derive(Debug)]
pub struct EngagementLock {
    pub eng: i64,
    pub path: PathBuf,
    #[cfg(unix)]
    _lock: crate::sys::FileLock,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockError {
    /// another process holds it: "engagement #7 is running"
    Busy { eng: i64 },
    Io(String),
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LockError::Busy { eng } => write!(f, "engagement #{} is running in another beskar (its lock is held)", eng),
            LockError::Io(e) => write!(f, "engagement lock: {}", e),
        }
    }
}

impl std::error::Error for LockError {}

impl EngagementLock {
    /// Take the lock without waiting. `Busy` when another hunt or resume holds it.
    #[cfg(unix)]
    pub fn acquire(data_dir: &Path, eng: i64) -> Result<EngagementLock, LockError> {
        let path = lock_path(data_dir, eng);
        match crate::sys::try_lock_exclusive(&path) {
            Ok(Some(l)) => Ok(EngagementLock { eng, path, _lock: l }),
            Ok(None) => Err(LockError::Busy { eng }),
            Err(e) => Err(LockError::Io(format!("{}: {}", path.display(), e))),
        }
    }

    /// Non-Unix dev builds have no `flock`: the lock is recorded but excludes nothing.
    #[cfg(not(unix))]
    pub fn acquire(data_dir: &Path, eng: i64) -> Result<EngagementLock, LockError> {
        let path = lock_path(data_dir, eng);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| LockError::Io(e.to_string()))?;
        }
        Ok(EngagementLock { eng, path })
    }
}

/// Serve the control socket until `cancel`, forwarding `RELOAD_SCOPE` as `EngineCmd::ReloadScope`
/// with `try_send`. The socket file is created `0600`, owned by `SUDO_UID` when beskar runs as
/// root under sudo, and removed on exit. Anything but the one message closes the connection.
#[cfg(unix)]
pub async fn serve(path: PathBuf, tx: mpsc::Sender<EngineCmd>, cancel: CancellationToken) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncReadExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // a socket left behind by a crashed hunt: the engagement lock is ours, so nobody listens on it
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() || m.is_dir() => return Err(std::io::Error::other(format!("{} is not a socket", path.display()))),
        Ok(_) => std::fs::remove_file(&path)?,
        Err(_) => {}
    }
    let listener = tokio::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    if crate::sys::is_root() {
        if let Ok(Some(inv)) = crate::sys::invoking_user() {
            let _ = std::os::unix::fs::lchown(&path, Some(inv.uid), Some(inv.gid));
        }
    }
    let _cleanup = RemoveOnDrop(path.clone());
    loop {
        let (mut stream, _) = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            a = listener.accept() => match a {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "control socket accept");
                    continue;
                }
            },
        };
        // one message, read to EOF (or one byte past it) with a short deadline; a client that
        // never sends is dropped
        let mut buf = [0u8; RELOAD_SCOPE.len() + 1];
        let mut n = 0;
        let read = async {
            while n < buf.len() {
                match stream.read(&mut buf[n..]).await {
                    Ok(0) | Err(_) => break,
                    Ok(k) => n += k,
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), read).await;
        if &buf[..n] == RELOAD_SCOPE {
            if tx.try_send(EngineCmd::ReloadScope).is_err() {
                tracing::warn!("control socket: the command channel is full or closed; reload not queued");
            }
        } else {
            tracing::warn!(bytes = n, "control socket: refused a message that is not ReloadScope");
        }
        drop(stream);
    }
}

/// Non-Unix dev builds have no unix sockets.
#[cfg(not(unix))]
pub async fn serve(path: PathBuf, tx: mpsc::Sender<EngineCmd>, cancel: CancellationToken) -> std::io::Result<()> {
    let _ = (path, tx, cancel);
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "the control socket needs Linux"))
}

#[cfg(unix)]
struct RemoveOnDrop(PathBuf);

#[cfg(unix)]
impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// `beskar scope reload` from another terminal: send the one message to a running hunt's socket.
#[cfg(unix)]
pub async fn send_reload(path: &Path) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut s = tokio::net::UnixStream::connect(path).await?;
    s.write_all(RELOAD_SCOPE).await?;
    s.shutdown().await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn the_lock_is_exclusive_flock() {
        let d = tempfile::tempdir().unwrap();
        let held = EngagementLock::acquire(d.path(), 7).unwrap();
        assert_eq!(EngagementLock::acquire(d.path(), 7).unwrap_err(), LockError::Busy { eng: 7 });
        // the same probe the hosts actor and doctor --orphans use
        assert!(crate::sys::try_lock_exclusive(&lock_path(d.path(), 7)).unwrap().is_none());
        assert!(EngagementLock::acquire(d.path(), 8).is_ok(), "another engagement is independent");
        drop(held);
        assert!(EngagementLock::acquire(d.path(), 7).is_ok());
    }

    #[tokio::test]
    async fn the_socket_accepts_only_reload_scope() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let path = socket_path(d.path(), 3);
        let (tx, mut rx) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(serve(path.clone(), tx, cancel.clone()));
        for _ in 0..100 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        // anything else is refused: Quit, a prefix, garbage, a longer message
        for msg in [&b"Quit\n"[..], b"Reload", b"\x1b[2J", b"ReloadScope\nQuit\n"] {
            let mut s = tokio::net::UnixStream::connect(&path).await.unwrap();
            let _ = s.write_all(msg).await;
            let _ = s.shutdown().await;
        }
        send_reload(&path).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap();
        assert_eq!(got, Some(EngineCmd::ReloadScope));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(rx.try_recv().is_err(), "exactly one command came through");
        cancel.cancel();
        task.await.unwrap().unwrap();
        assert!(!path.exists(), "the socket is removed on exit");
    }
}

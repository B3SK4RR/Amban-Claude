//! The scope gate. Some tools choose their own next address: a browser loads whatever a page names, a
//! crawler follows redirects, and wget opens an FTP data connection wherever the server says. Those tools
//! get a listener on loopback instead, and it dials only what the hunt may touch. Names are never looked
//! up here: a name the hunt doesn't know is refused.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{copy_bidirectional, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// The proxy flag of each tool that goes where a page sends it.
pub fn proxy_flag(tool: &str) -> Option<&'static str> {
    match tool {
        "gowitness" => Some("--chrome-proxy"),
        "katana" => Some("-proxy"),
        _ => None,
    }
}

const DIAL: Duration = Duration::from_secs(10);
const HEAD_MAX: usize = 64 * 1024;
const LINE_MAX: u64 = 8 * 1024;

/// What a browser may load.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allowed {
    pub ips: BTreeSet<IpAddr>,
    pub names: BTreeMap<String, IpAddr>,
}

impl Allowed {
    /// The address to dial for `host`, or `None` when it isn't ours to touch.
    fn address(&self, host: &str) -> Option<IpAddr> {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        match bare.parse::<IpAddr>() {
            Ok(ip) => Some(ip.to_canonical()).filter(|ip| self.ips.contains(ip)),
            Err(_) => self.names.get(&crate::fact::identity::name(bare)).copied(),
        }
    }
}

/// The operator's `--proxy`. Everything the gate dials goes through it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Upstream {
    Direct,
    Socks(String),
    Http(String),
}

impl Upstream {
    fn parse(proxy: Option<&str>) -> io::Result<Upstream> {
        let Some(p) = proxy.map(str::trim) else { return Ok(Upstream::Direct) };
        if p.starts_with("https://") {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "an https:// proxy is not supported here"));
        }
        if p.starts_with("http://") {
            let u = url::Url::parse(p).map_err(io::Error::other)?;
            let host = u.host_str().ok_or_else(|| io::Error::other("the proxy has no host"))?;
            return Ok(Upstream::Http(format!("{}:{}", host, u.port_or_known_default().unwrap_or(80))));
        }
        let addr = ["socks5h://", "socks5://", "socks://"].iter().find_map(|s| p.strip_prefix(s)).unwrap_or(p);
        Ok(Upstream::Socks(addr.trim_end_matches('/').to_string()))
    }

    async fn dial(&self, to: SocketAddr) -> io::Result<TcpStream> {
        tokio::time::timeout(DIAL, async {
            match self {
                Upstream::Direct => TcpStream::connect(to).await,
                Upstream::Socks(p) => {
                    let mut s = TcpStream::connect(p).await?;
                    s.write_all(&[5, 1, 0]).await?;
                    let mut hello = [0u8; 2];
                    s.read_exact(&mut hello).await?;
                    if hello != [5, 0] {
                        return Err(io::Error::other("the SOCKS proxy wants a login"));
                    }
                    let mut req = vec![5, 1, 0];
                    match to.ip() {
                        IpAddr::V4(a) => {
                            req.push(1);
                            req.extend(a.octets());
                        }
                        IpAddr::V6(a) => {
                            req.push(4);
                            req.extend(a.octets());
                        }
                    }
                    req.extend(to.port().to_be_bytes());
                    s.write_all(&req).await?;
                    let mut rep = [0u8; 4];
                    s.read_exact(&mut rep).await?;
                    if rep[1] != 0 {
                        return Err(io::Error::other(format!("the SOCKS proxy refused ({})", rep[1])));
                    }
                    let left = match rep[3] {
                        1 => 4,
                        4 => 16,
                        3 => usize::from(s.read_u8().await?),
                        _ => return Err(io::Error::other("bad SOCKS reply")),
                    };
                    s.read_exact(&mut vec![0u8; left + 2]).await?;
                    Ok(s)
                }
                Upstream::Http(p) => {
                    let mut s = TcpStream::connect(p).await?;
                    s.write_all(format!("CONNECT {0} HTTP/1.1\r\nHost: {0}\r\n\r\n", to).as_bytes()).await?;
                    let (head, rest) = read_head(&mut s).await?;
                    let ok = head.split(' ').nth(1).is_some_and(|c| c.starts_with('2'));
                    if !ok || !rest.is_empty() {
                        return Err(io::Error::other("the HTTP proxy refused the connection"));
                    }
                    Ok(s)
                }
            }
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }
}

/// One per hunt. The listeners start with the first tool that needs them and end with the hunt.
pub struct Gate {
    upstream: Option<String>,
    allowed: Arc<Mutex<Allowed>>,
    http: tokio::sync::Mutex<Option<SocketAddr>>,
    ftp: tokio::sync::Mutex<HashMap<SocketAddr, SocketAddr>>,
    stop: CancellationToken,
}

impl Gate {
    pub fn new(proxy: Option<String>, stop: CancellationToken) -> Gate {
        Gate { upstream: proxy, allowed: Arc::default(), http: Default::default(), ftp: Default::default(), stop }
    }

    pub fn allow(&self, a: Allowed) {
        *self.allowed.lock() = a;
    }

    /// `argv` as `tool` must be started, so that every connection it makes goes through the gate. The
    /// stored argv stays as rendered: ports here change from hunt to hunt.
    pub async fn wrap(&self, tool: &str, mut argv: Vec<String>) -> io::Result<Vec<String>> {
        if let Some(flag) = proxy_flag(tool) {
            let url = format!("http://{}", self.http().await?);
            match argv.iter().position(|a| a == flag).filter(|i| i + 1 < argv.len()) {
                Some(i) => argv[i + 1] = url,
                None => argv.extend([flag.into(), url]),
            }
        } else if tool == "wget" {
            for a in argv.iter_mut().filter(|a| a.starts_with("ftp://")) {
                let mut u = url::Url::parse(a).map_err(io::Error::other)?;
                let ip = u.host_str().and_then(|h| h.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok());
                let ip = ip.ok_or_else(|| io::Error::other("the FTP URL has no address"))?;
                let here = self.ftp(SocketAddr::new(ip, u.port().unwrap_or(21))).await?;
                u.set_ip_host(here.ip()).and_then(|_| u.set_port(Some(here.port()))).map_err(|_| io::Error::other("bad FTP URL"))?;
                *a = u.to_string();
            }
        }
        Ok(argv)
    }

    /// The HTTP proxy for browsers.
    async fn http(&self) -> io::Result<SocketAddr> {
        let mut at = self.http.lock().await;
        if let Some(a) = *at {
            return Ok(a);
        }
        let up = Upstream::parse(self.upstream.as_deref())?;
        let allowed = self.allowed.clone();
        let a = self.listen(move |c| browse(c, allowed.clone(), up.clone())).await?;
        *at = Some(a);
        Ok(a)
    }

    /// A relay for one FTP server the scheduler already admitted.
    async fn ftp(&self, server: SocketAddr) -> io::Result<SocketAddr> {
        let mut at = self.ftp.lock().await;
        if let Some(a) = at.get(&server) {
            return Ok(*a);
        }
        let up = Upstream::parse(self.upstream.as_deref())?;
        let a = self.listen(move |c| ftp_session(c, server, up.clone())).await?;
        at.insert(server, a);
        Ok(a)
    }

    async fn listen<F, Fut>(&self, serve: F) -> io::Result<SocketAddr>
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = io::Result<()>> + Send + 'static,
    {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let at = l.local_addr()?;
        let stop = self.stop.clone();
        tokio::spawn(async move {
            loop {
                let conn = tokio::select! {
                    _ = stop.cancelled() => return,
                    c = l.accept() => c,
                };
                let Ok((conn, _)) = conn else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let (work, stop) = (serve(conn), stop.clone());
                tokio::spawn(async move {
                    tokio::select! {
                        _ = stop.cancelled() => {}
                        r = work => if let Err(e) = r { tracing::debug!(error = %e, "scope gate") }
                    }
                });
            }
        });
        Ok(at)
    }
}

/// Up to and including the blank line, and whatever came after it.
async fn read_head(s: &mut TcpStream) -> io::Result<(String, Vec<u8>)> {
    let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return Ok((String::from_utf8_lossy(&buf).into_owned(), rest));
        }
        if buf.len() > HEAD_MAX {
            return Err(io::Error::other("request head too long"));
        }
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// One browser connection: `CONNECT host:port`, or requests with absolute `http://` URLs. The connection
/// is reused like any other, so every request on it is checked.
async fn browse(mut c: TcpStream, allowed: Arc<Mutex<Allowed>>, up: Upstream) -> io::Result<()> {
    let mut buf: Vec<u8> = Vec::new();
    let mut server: Option<(SocketAddr, TcpStream)> = None;
    let mut body = 0u64;
    let (mut from_c, mut from_s) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
    loop {
        if let Some((_, s)) = server.as_mut().filter(|_| body > 0 && !buf.is_empty()) {
            let n = usize::try_from(body).unwrap_or(usize::MAX).min(buf.len());
            s.write_all(&buf[..n]).await?;
            buf.drain(..n);
            body -= n as u64;
            continue;
        }
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n").filter(|_| body == 0) {
            let rest = buf.split_off(end + 4);
            let head = String::from_utf8_lossy(&std::mem::replace(&mut buf, rest)).into_owned();
            let Some(req) = Request::parse(&head) else { return refuse(&mut c, "400 Bad Request").await };
            let Some(ip) = allowed.lock().address(&req.host) else {
                tracing::debug!(host = %req.host, "scope gate: refused");
                return refuse(&mut c, "403 Forbidden").await;
            };
            let to = SocketAddr::new(ip, req.port);
            if req.tunnel || server.as_ref().is_none_or(|(at, _)| *at != to) {
                match up.dial(to).await {
                    Ok(s) => server = Some((to, s)),
                    Err(e) => {
                        tracing::debug!(host = %req.host, error = %e, "scope gate: dial");
                        return refuse(&mut c, "502 Bad Gateway").await;
                    }
                }
            }
            let Some((_, s)) = server.as_mut() else { continue };
            if req.tunnel {
                c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
            } else {
                s.write_all(req.head.as_bytes()).await?;
            }
            if req.tunnel || req.open_ended {
                s.write_all(&buf).await?;
                return copy_bidirectional(&mut c, s).await.map(|_| ());
            }
            body = req.body;
            continue;
        }
        if body == 0 && buf.len() > HEAD_MAX {
            return Err(io::Error::other("request head too long"));
        }
        let reply = async {
            match server.as_mut() {
                Some((_, s)) => s.read(&mut from_s).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            n = c.read(&mut from_c) => match n? {
                0 => return Ok(()),
                n => buf.extend_from_slice(&from_c[..n]),
            },
            n = reply => match n? {
                0 => return Ok(()),
                n => c.write_all(&from_s[..n]).await?,
            },
        }
    }
}

async fn refuse(c: &mut TcpStream, status: &str) -> io::Result<()> {
    c.write_all(format!("HTTP/1.1 {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status).as_bytes()).await
}

/// One proxy request, its head rewritten for the server itself.
struct Request {
    host: String,
    port: u16,
    tunnel: bool,
    head: String,
    body: u64,
    /// a chunked body or a protocol switch: the connection belongs to this server from here on
    open_ended: bool,
}

impl Request {
    fn parse(head: &str) -> Option<Request> {
        let mut lines = head.split("\r\n");
        let mut first = lines.next()?.split(' ');
        let (method, target, version) = (first.next()?, first.next()?, first.next()?);
        let tunnel = method == "CONNECT";
        let u = url::Url::parse(&if tunnel { format!("https://{}", target) } else { target.to_string() }).ok()?;
        if u.scheme() != if tunnel { "https" } else { "http" } {
            return None;
        }
        let query = u.query().map(|q| format!("?{}", q)).unwrap_or_default();
        let mut r = Request { host: u.host_str()?.to_string(), port: u.port_or_known_default()?, tunnel, head: format!("{} {}{} {}\r\n", method, u.path(), query, version), body: 0, open_ended: false };
        for l in lines.filter(|l| !l.is_empty()) {
            let (name, value) = l.split_once(':')?;
            match name.to_ascii_lowercase().as_str() {
                "proxy-connection" | "proxy-authorization" => continue,
                "content-length" => r.body = value.trim().parse().ok()?,
                "transfer-encoding" | "upgrade" => r.open_ended = true,
                _ => {}
            }
            r.head.push_str(l);
            r.head.push_str("\r\n");
        }
        r.head.push_str("\r\n");
        Some(r)
    }
}

/// One FTP control connection. Only the port of a passive reply is used; the address is always `server`.
async fn ftp_session(c: TcpStream, server: SocketAddr, up: Upstream) -> io::Result<()> {
    let s = up.dial(server).await?;
    let ((cr, mut cw), (sr, mut sw)) = (c.into_split(), s.into_split());
    let to_server = async move {
        let mut r = BufReader::new(cr);
        while let Some(line) = read_line(&mut r).await? {
            let verb = line.split(|b| b.is_ascii_whitespace()).next().unwrap_or_default().to_ascii_uppercase();
            let line: &[u8] = match verb.as_slice() {
                // the tool sees an IPv4 address, whatever the server has
                b"PASV" if server.is_ipv6() => b"EPSV\r\n",
                // active mode names a loopback address: without it the server just says no
                b"PORT" | b"EPRT" => b"PORT\r\n",
                _ => &line,
            };
            sw.write_all(line).await?;
        }
        sw.shutdown().await
    };
    let to_client = async move {
        let mut r = BufReader::new(sr);
        while let Some(line) = read_line(&mut r).await? {
            let out = match passive_port(&line) {
                Some(p) => {
                    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                    let here = l.local_addr()?.port();
                    let (up, data) = (up.clone(), SocketAddr::new(server.ip(), p));
                    tokio::spawn(async move {
                        let Ok(Ok((mut a, _))) = tokio::time::timeout(DIAL, l.accept()).await else { return };
                        if let Ok(mut b) = up.dial(data).await {
                            let _ = copy_bidirectional(&mut a, &mut b).await;
                        }
                    });
                    format!("227 Entering Passive Mode (127,0,0,1,{},{})\r\n", here >> 8, here & 255).into_bytes()
                }
                None => line,
            };
            cw.write_all(&out).await?;
        }
        cw.shutdown().await
    };
    tokio::try_join!(to_server, to_client).map(|_| ())
}

/// One line with its ending; `None` at the end.
async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut v = Vec::new();
    r.take(LINE_MAX).read_until(b'\n', &mut v).await?;
    Ok((!v.is_empty()).then_some(v))
}

/// The port of a `227 ... (h1,h2,h3,h4,p1,p2)` or `229 ... (|||port|)` reply.
fn passive_port(line: &[u8]) -> Option<u16> {
    let t = String::from_utf8_lossy(line);
    if let Some(e) = t.strip_prefix("229 ") {
        return e.split_once("(|||")?.1.split_once('|')?.0.parse().ok().filter(|p| *p != 0);
    }
    let t = t.strip_prefix("227 ")?;
    let n: Vec<u8> = t.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(str::parse::<u8>).collect::<Result<_, _>>().ok()?;
    let [.., p1, p2] = n[..] else { return None };
    (n.len() == 6).then(|| u16::from_be_bytes([p1, p2])).filter(|p| *p != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const OURS: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
    const OTHER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

    fn gate(proxy: Option<String>) -> (Gate, tokio_util::sync::DropGuard) {
        let stop = CancellationToken::new();
        let g = Gate::new(proxy, stop.clone());
        g.allow(Allowed { ips: [IpAddr::V4(OURS)].into(), names: [("app.lab".to_string(), IpAddr::V4(OURS))].into() });
        (g, stop.drop_guard())
    }

    /// A server that answers every request with the request itself, and counts its connections.
    async fn echo(ip: Ipv4Addr, port: u16) -> (SocketAddr, Arc<AtomicUsize>) {
        let l = TcpListener::bind((ip, port)).await.unwrap();
        let (at, n) = (l.local_addr().unwrap(), Arc::new(AtomicUsize::new(0)));
        let seen = n.clone();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    while let Ok((head, mut rest)) = read_head(&mut c).await {
                        let len = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).map_or(0, |v| v.parse().unwrap());
                        while rest.len() < len {
                            assert!(c.read_buf(&mut rest).await.unwrap() > 0);
                        }
                        let got = format!("{}{}", head, String::from_utf8_lossy(&rest));
                        if c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", got.len(), got).as_bytes()).await.is_err() || got.contains("Connection: close") {
                            return;
                        }
                    }
                });
            }
        });
        (at, n)
    }

    /// One request on an open connection, and its whole answer.
    async fn next(c: &mut TcpStream, req: String) -> String {
        c.write_all(req.as_bytes()).await.unwrap();
        let (head, mut body) = tokio::time::timeout(Duration::from_secs(5), read_head(c)).await.expect("an answer").unwrap();
        let len: usize = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
        while body.len() < len {
            assert!(c.read_buf(&mut body).await.unwrap() > 0);
        }
        head + &String::from_utf8_lossy(&body)
    }

    async fn ask(gate: SocketAddr, req: String) -> String {
        let mut c = TcpStream::connect(gate).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        let mut v = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut v)).await.expect("an answer");
        String::from_utf8_lossy(&v).into_owned()
    }

    #[tokio::test]
    async fn a_browser_reaches_only_what_is_in_scope() {
        let (g, _stop) = gate(None);
        let (ours, _) = echo(OURS, 0).await;
        let (other, visits) = echo(OTHER, ours.port()).await;
        let at = g.http().await.unwrap();
        let p = ours.port();

        let r = ask(at, format!("GET http://{}/a/b?c=d HTTP/1.1\r\nHost: x\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n", ours)).await;
        assert!(r.contains("GET /a/b?c=d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"), "{}", r);
        assert!(ask(at, format!("GET http://APP.lab:{}/ HTTP/1.1\r\nConnection: close\r\n\r\n", p)).await.contains("200 OK"), "a known name goes to its own address");
        assert!(ask(at, format!("CONNECT app.lab:{} HTTP/1.1\r\n\r\nGET /in HTTP/1.1\r\nConnection: close\r\n\r\n", p)).await.contains("GET /in"), "a tunnel, early data included");

        for bad in [
            format!("GET http://{}/ HTTP/1.1\r\n\r\n", other),
            format!("CONNECT {} HTTP/1.1\r\n\r\n", other),
            format!("GET http://localhost:{}/ HTTP/1.1\r\n\r\n", p),
            "CONNECT fonts.example.com:443 HTTP/1.1\r\n\r\n".to_string(),
            "GET / HTTP/1.1\r\n\r\n".to_string(),
            "GET file:///etc/passwd HTTP/1.1\r\n\r\n".to_string(),
        ] {
            let r = ask(at, bad.clone()).await;
            assert!(r.starts_with("HTTP/1.1 40"), "{}: {}", bad, r);
        }
        assert_eq!(visits.load(Ordering::SeqCst), 0, "the other host saw nothing");

        g.allow(Allowed::default());
        assert!(ask(at, format!("GET http://{}/ HTTP/1.1\r\n\r\n", ours)).await.starts_with("HTTP/1.1 403"), "out of scope now");
    }

    /// Go's client keeps one proxy connection for every host, so each request on it is checked.
    #[tokio::test]
    async fn a_reused_connection_is_checked_every_time() {
        let (g, _stop) = gate(None);
        let (ours, conns) = echo(OURS, 0).await;
        let (other, visits) = echo(OTHER, ours.port()).await;
        let mut c = TcpStream::connect(g.http().await.unwrap()).await.unwrap();
        for i in 0..5 {
            assert!(next(&mut c, format!("GET http://{}/{} HTTP/1.1\r\n\r\n", ours, i)).await.contains(&format!("GET /{} ", i)));
        }
        let r = next(&mut c, format!("POST http://{}/p HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello", ours)).await;
        assert!(r.ends_with("\r\n\r\nhello"), "{}", r);
        assert_eq!(conns.load(Ordering::SeqCst), 1, "one connection to the server for all of them");
        assert!(next(&mut c, format!("GET http://{}/ HTTP/1.1\r\n\r\n", other)).await.starts_with("HTTP/1.1 403"));
        assert_eq!(visits.load(Ordering::SeqCst), 0);
    }

    /// The server names another address for the data connection. The bytes come from the server anyway.
    #[tokio::test]
    async fn an_ftp_server_cannot_send_us_elsewhere() {
        let (g, _stop) = gate(None);
        let data = TcpListener::bind((OURS, 0)).await.unwrap();
        let p = data.local_addr().unwrap().port();
        let (_, visits) = echo(OTHER, p).await;
        tokio::spawn(async move {
            while let Ok((mut c, _)) = data.accept().await {
                let _ = c.write_all(b"listing").await;
            }
        });
        let ctl = TcpListener::bind((OURS, 0)).await.unwrap();
        let server = ctl.local_addr().unwrap();
        tokio::spawn(async move {
            let (c, _) = ctl.accept().await.unwrap();
            let (r, mut w) = c.into_split();
            let mut r = BufReader::new(r);
            w.write_all(b"220 hi\r\n").await.unwrap();
            while let Ok(Some(l)) = read_line(&mut r).await {
                let a = match l.as_slice() {
                    b"PASV\r\n" => format!("227 Entering Passive Mode (127,0,0,2,{},{})\r\n", p >> 8, p & 255),
                    b"PORT\r\n" => "501 no\r\n".into(),
                    l => format!("200 {}", String::from_utf8_lossy(l)),
                };
                w.write_all(a.as_bytes()).await.unwrap();
            }
        });

        let argv = g.wrap("wget", vec!["wget".into(), format!("ftp://anonymous:anonymous@{}/", server)]).await.unwrap();
        let u = url::Url::parse(&argv[1]).unwrap();
        assert_eq!((u.username(), u.password(), u.host_str()), ("anonymous", Some("anonymous"), Some("127.0.0.1")));
        assert_ne!(u.port(), Some(server.port()));
        let c = TcpStream::connect((OURS, u.port().unwrap())).await.unwrap();
        let (r, mut w) = c.into_split();
        let mut r = BufReader::new(r);
        assert_eq!(read_line(&mut r).await.unwrap().unwrap(), b"220 hi\r\n");
        w.write_all(b"PASV\r\n").await.unwrap();
        let reply = read_line(&mut r).await.unwrap().unwrap();
        assert!(reply.starts_with(b"227 Entering Passive Mode (127,0,0,1,"), "{}", String::from_utf8_lossy(&reply));
        let mut d = TcpStream::connect((OURS, passive_port(&reply).unwrap())).await.unwrap();
        let mut got = String::new();
        d.read_to_string(&mut got).await.unwrap();
        assert_eq!(got, "listing");
        assert_eq!(visits.load(Ordering::SeqCst), 0, "nobody went to the address the server named");
        w.write_all(b"PORT 127,0,0,1,4,1\r\n").await.unwrap();
        assert_eq!(read_line(&mut r).await.unwrap().unwrap(), b"501 no\r\n", "active mode fails at once");
    }

    /// With `--proxy` the gate doesn't dial the target itself.
    #[tokio::test]
    async fn the_operators_proxy_stays_in_the_path() {
        let l = TcpListener::bind((OURS, 0)).await.unwrap();
        let socks = l.local_addr().unwrap();
        let asked = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut hello = [0u8; 3];
            c.read_exact(&mut hello).await.unwrap();
            c.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            c.read_exact(&mut req).await.unwrap();
            c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            let (head, _) = read_head(&mut c).await.unwrap();
            c.write_all(b"HTTP/1.1 200 via\r\n\r\n").await.unwrap();
            (req, head)
        });
        let (g, _stop) = gate(Some(format!("socks5h://{}", socks)));
        let r = ask(g.http().await.unwrap(), "GET http://app.lab:81/x HTTP/1.1\r\n\r\n".into()).await;
        assert!(r.contains("200 via"), "{}", r);
        let (req, head) = asked.await.unwrap();
        assert_eq!(req, [5, 1, 0, 1, 127, 0, 0, 1, 0, 81]);
        assert!(head.starts_with("GET /x "));

        let (g, _stop) = gate(Some("https://proxy.example:8443".into()));
        assert!(g.wrap("gowitness", vec!["gowitness".into()]).await.is_err(), "no gate, no browser");
    }

    #[tokio::test]
    async fn only_the_tools_that_wander_are_wrapped() {
        let (g, _stop) = gate(None);
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(g.wrap("nmap", v(&["nmap", "10.0.0.5"])).await.unwrap(), v(&["nmap", "10.0.0.5"]));
        let url = format!("http://{}", g.http().await.unwrap());
        assert_eq!(g.wrap("gowitness", v(&["gowitness", "scan"])).await.unwrap(), v(&["gowitness", "scan", "--chrome-proxy", &url]));
        let own = v(&["gowitness", "--chrome-proxy", "socks5://10.8.0.1:1080", "scan"]);
        assert_eq!(g.wrap("katana", v(&["katana", "-u", "x"])).await.unwrap(), v(&["katana", "-u", "x", "-proxy", &url]));
        assert_eq!(g.wrap("gowitness", own).await.unwrap(), v(&["gowitness", "--chrome-proxy", &url, "scan"]), "the operator's proxy is behind the gate");
    }

    #[test]
    fn passive_replies() {
        assert_eq!(passive_port(b"227 Entering Passive Mode (10,0,0,5,4,1).\r\n"), Some(1025));
        assert_eq!(passive_port(b"229 Entering Extended Passive Mode (|||6446|)\r\n"), Some(6446));
        for bad in ["227 Entering Passive Mode (10,0,0,5,4)\r\n", "227 (10,0,0,5,999,1)\r\n", "227 (10,0,0,5,0,0)\r\n", "229 (|||0|)\r\n", "200 ok\r\n"] {
            assert_eq!(passive_port(bad.as_bytes()), None, "{}", bad);
        }
    }
}

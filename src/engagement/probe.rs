//! The fingerprint check of engagement recall: a reused address joins a known engagement only when the
//! target shows something recorded there (SSH host key, TLS certificate, AD domain). Only after
//! authorization, only to the seed, only on ports a candidate recorded, one connection at a time, at most
//! [`MAX_LOUD`] loud / [`MAX_STEALTH`] stealth. Nothing is logged in to.
use super::recall::{Assets, Print};
use crate::lane::model::Mode;
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const MAX_LOUD: usize = 3;
pub const MAX_STEALTH: usize = 1;

/// The whole check of one port: connect, ask, read.
const CHECK_TIMEOUT: Duration = Duration::from_secs(6);

/// One connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    /// read the host key of one of these types (nmap's names: `ED25519`, `ECDSA`, `RSA`, `DSA`)
    Ssh { port: u16, algs: BTreeSet<String> },
    Tls { port: u16 },
    Ldap { port: u16 },
}

/// TLS services that do not speak HTTP: the certificate check would not get an answer there.
const NOT_HTTPS: &[u16] = &[25, 110, 143, 465, 563, 587, 636, 853, 989, 990, 992, 993, 995, 1433, 3269, 3306, 3389, 5061, 5432, 6697, 8883];

/// The connections worth making for these candidates, strongest evidence first: an SSH host key, then a
/// certificate, then the AD domain; ports recorded on the seed's own address before ports other hosts of
/// the engagement had them on. Empty when there is nothing to compare with.
pub fn plan(ip: IpAddr, candidates: &[&Assets], mode: Mode) -> Vec<Check> {
    let ip = ip.to_canonical();
    // (kind, elsewhere, port) sorts into the order above
    let mut want: BTreeSet<(u8, bool, u16)> = BTreeSet::new();
    for p in candidates.iter().flat_map(|a| &a.prints) {
        match p {
            Print::SshKey { ip: i, port, .. } => want.insert((0, *i != ip, *port)),
            Print::Cert { ip: i, port, .. } if !NOT_HTTPS.contains(port) => want.insert((1, *i != ip, *port)),
            Print::Cert { .. } => false,
            Print::AdDomain { ip: i, .. } => want.insert((2, *i != ip, 389)),
        };
    }
    let mut out: Vec<Check> = Vec::new();
    for (kind, _, port) in want {
        let c = match kind {
            0 => {
                let algs = candidates.iter().flat_map(|a| &a.prints).filter_map(|p| match p {
                    Print::SshKey { port: q, alg, .. } if *q == port => Some(alg.clone()),
                    _ => None,
                });
                Check::Ssh { port, algs: algs.collect() }
            }
            1 => Check::Tls { port },
            _ => Check::Ldap { port },
        };
        if !out.contains(&c) {
            out.push(c);
        }
    }
    // one of each kind before a second of any: a closed SSH port must not cost the whole check
    let rank = |c: &Check| match c {
        Check::Ssh { .. } => 0,
        Check::Tls { .. } => 1,
        Check::Ldap { .. } => 2,
    };
    let mut nth = [0usize; 3];
    let mut keyed: Vec<((usize, usize), Check)> = out
        .into_iter()
        .map(|c| {
            let r = rank(&c);
            nth[r] += 1;
            ((nth[r], r), c)
        })
        .collect();
    keyed.sort_by_key(|(k, _)| *k);
    keyed.truncate(if mode == Mode::Stealth { MAX_STEALTH } else { MAX_LOUD });
    keyed.into_iter().map(|(_, c)| c).collect()
}

/// `ssh/22, https/443`, for the line that says what the check does.
pub fn describe(checks: &[Check]) -> String {
    checks
        .iter()
        .map(|c| match c {
            Check::Ssh { port, .. } => format!("ssh/{}", port),
            Check::Tls { port } => format!("https/{}", port),
            Check::Ldap { port } => format!("ldap/{}", port),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Run the checks in order until `enough` says the prints seen so far settle it. Returns the prints and
/// how many connections were made. A closed or silent port is simply no evidence.
pub async fn run(ip: IpAddr, checks: &[Check], enough: impl Fn(&[Print]) -> bool) -> (Vec<Print>, usize) {
    let mut seen = Vec::new();
    let mut made = 0;
    for c in checks {
        made += 1;
        let got = tokio::time::timeout(CHECK_TIMEOUT, one(ip, c)).await;
        match got {
            Ok(Ok(p)) => seen.push(p),
            Ok(Err(e)) => tracing::info!("fingerprint check {}: {}", describe(std::slice::from_ref(c)), e),
            Err(_) => tracing::info!("fingerprint check {}: no answer in time", describe(std::slice::from_ref(c))),
        }
        if enough(&seen) {
            break;
        }
    }
    (seen, made)
}

async fn one(ip: IpAddr, c: &Check) -> io::Result<Print> {
    match c {
        Check::Ssh { port, algs } => ssh_key(ip, *port, algs).await.map(|(alg, md5)| Print::SshKey { ip, port: *port, alg, md5 }),
        Check::Tls { port } => cert(ip, *port).await.map(|sha256| Print::Cert { ip, port: *port, sha256 }),
        Check::Ldap { port } => ad_domain(ip, *port).await.map(|domain| Print::AdDomain { ip, domain }),
    }
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

// SSH: the key exchange up to the server's host key (RFC 4253, RFC 5656, RFC 8731)

const MSG_KEXINIT: u8 = 20;
const MSG_KEX_INIT: u8 = 30;
const MSG_KEX_REPLY: u8 = 31;
const MAX_PACKET: usize = 64 * 1024;

const KEX: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"];

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend(s);
}

/// One unencrypted binary packet.
fn packet(payload: &[u8]) -> Vec<u8> {
    let mut pad = 8 - (5 + payload.len()) % 8;
    if pad < 4 {
        pad += 8;
    }
    let mut out = Vec::with_capacity(5 + payload.len() + pad);
    out.extend(((1 + payload.len() + pad) as u32).to_be_bytes());
    out.push(pad as u8);
    out.extend(payload);
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

async fn read_packet(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = [0u8; 5];
    s.read_exact(&mut head).await?;
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    let pad = head[4] as usize;
    if !(2..=MAX_PACKET).contains(&len) || pad + 1 > len {
        return Err(bad("bad SSH packet length"));
    }
    let mut body = vec![0u8; len - 1];
    s.read_exact(&mut body).await?;
    body.truncate(len - 1 - pad);
    Ok(body)
}

/// A length-prefixed string at `at`, and the offset after it.
fn take_str(b: &[u8], at: usize) -> io::Result<(&[u8], usize)> {
    let len = b.get(at..at + 4).map(|l| u32::from_be_bytes([l[0], l[1], l[2], l[3]]) as usize).ok_or_else(|| bad("short SSH message"))?;
    let end = (at + 4).checked_add(len).filter(|e| *e <= b.len()).ok_or_else(|| bad("short SSH string"))?;
    Ok((&b[at + 4..end], end))
}

fn key_algs(algs: &BTreeSet<String>) -> String {
    let mut v: Vec<&str> = Vec::new();
    for a in ["ED25519", "ECDSA", "RSA", "DSA"].iter().filter(|a| algs.is_empty() || algs.contains(**a)) {
        v.extend(match *a {
            "ED25519" => &["ssh-ed25519"][..],
            "ECDSA" => &["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"],
            "RSA" => &["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"],
            _ => &["ssh-dss"],
        });
    }
    v.join(",")
}

fn kexinit(algs: &BTreeSet<String>) -> Vec<u8> {
    let mut p = vec![MSG_KEXINIT];
    p.extend(rand::random::<[u8; 16]>());
    put_str(&mut p, KEX.join(",").as_bytes());
    put_str(&mut p, key_algs(algs).as_bytes());
    for _ in 0..2 {
        put_str(&mut p, b"aes128-ctr,aes256-ctr,chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes128-cbc,3des-cbc");
    }
    for _ in 0..2 {
        put_str(&mut p, b"hmac-sha2-256,hmac-sha2-512,hmac-sha1");
    }
    for _ in 0..2 {
        put_str(&mut p, b"none,zlib@openssh.com");
    }
    for _ in 0..2 {
        put_str(&mut p, b"");
    }
    p.push(0); // first_kex_packet_follows
    p.extend([0u8; 4]);
    p
}

/// Our half of the exchange. The shared secret is never computed (the connection ends at the host
/// key), so any well-formed public value does.
fn kex_public(kex: &str) -> Vec<u8> {
    let mut p = vec![MSG_KEX_INIT];
    if kex.starts_with("curve25519") {
        put_str(&mut p, &rand::random::<[u8; 32]>());
    } else if kex.starts_with("ecdh") {
        // the base point of P-256: a valid point on the curve
        const G: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        put_str(&mut p, &hex::decode(G).unwrap_or_default());
    } else {
        // a positive number below the 1024-bit and 2048-bit primes
        let mut e = rand::random::<[u8; 120]>();
        e[0] = 0x40 | (e[0] & 0x3f);
        put_str(&mut p, &e);
    }
    p
}

/// The type and MD5 of the server's host key, as nmap's `ssh-hostkey` prints them.
async fn ssh_key(ip: IpAddr, port: u16, algs: &BTreeSet<String>) -> io::Result<(String, String)> {
    let mut s = TcpStream::connect(SocketAddr::new(ip, port)).await?;
    s.write_all(b"SSH-2.0-OpenSSH_9.9\r\n").await?;
    // lines before the identification string are allowed (RFC 4253 sec. 4.2)
    let mut line = Vec::new();
    let mut total = 0;
    loop {
        let b = s.read_u8().await?;
        total += 1;
        if total > 8192 {
            return Err(bad("no SSH identification"));
        }
        if b != b'\n' {
            line.push(b);
        } else if line.starts_with(b"SSH-") {
            break;
        } else {
            line.clear();
        }
    }
    s.write_all(&packet(&kexinit(algs))).await?;
    let mut kex = None;
    for _ in 0..8 {
        let p = read_packet(&mut s).await?;
        match p.first() {
            Some(&MSG_KEXINIT) => {
                let theirs = String::from_utf8_lossy(take_str(&p, 17)?.0).into_owned();
                let pick = KEX.iter().find(|k| theirs.split(',').any(|t| t == **k)).ok_or_else(|| bad("no common SSH key exchange"))?;
                s.write_all(&packet(&kex_public(pick))).await?;
                kex = Some(*pick);
            }
            Some(&MSG_KEX_REPLY) if kex.is_some() => return host_key(take_str(&p, 1)?.0),
            // disconnect
            Some(&1) | None => return Err(bad("the SSH server ended the exchange")),
            _ => {}
        }
    }
    Err(bad("no SSH host key"))
}

fn host_key(blob: &[u8]) -> io::Result<(String, String)> {
    let kind = String::from_utf8_lossy(take_str(blob, 0)?.0).into_owned();
    let alg = match kind.as_str() {
        "ssh-ed25519" => "ED25519",
        k if k.starts_with("ecdsa-") => "ECDSA",
        "ssh-rsa" => "RSA",
        "ssh-dss" => "DSA",
        _ => return Err(bad("unknown SSH host key type")),
    };
    Ok((alg.to_string(), md5(blob).iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(":")))
}

/// MD5 (RFC 1321). Only to compare with the key fingerprints nmap prints; it secures nothing.
pub(crate) fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    let k: Vec<u32> = (0..64).map(|i| (((i + 1) as f64).sin().abs() * 4294967296.0) as u32).collect();
    let mut h: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend(((data.len() as u64).wrapping_mul(8)).to_le_bytes());
    for block in msg.chunks(64) {
        let m: Vec<u32> = block.chunks(4).map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]])).collect();
        let [mut a, mut b, mut c, mut d] = h;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let t = a.wrapping_add(f).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(t.rotate_left(S[(i / 16) * 4 + i % 4]));
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 16];
    for (o, w) in out.chunks_mut(4).zip(h) {
        o.copy_from_slice(&w.to_le_bytes());
    }
    out
}

// TLS

/// SHA-256 of the certificate served to a client that names no host, as `tlsx` recorded it.
async fn cert(ip: IpAddr, port: u16) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    let client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CHECK_TIMEOUT)
        .build()
        .map_err(io::Error::other)?;
    let r = client.head(format!("https://{}/", SocketAddr::new(ip, port))).send().await.map_err(io::Error::other)?;
    let der = r.extensions().get::<reqwest::tls::TlsInfo>().and_then(|t| t.peer_certificate()).ok_or_else(|| bad("no certificate"))?;
    Ok(hex::encode(Sha256::digest(der)))
}

// LDAP rootDSE (RFC 4512 sec. 5.1): base search on "", one attribute

fn root_dse_request() -> Vec<u8> {
    const ATTR: &[u8] = b"defaultNamingContext";
    let tlv = |tag: u8, v: &[u8]| {
        let mut o = vec![tag, v.len() as u8]; // every value here is shorter than 128 bytes
        o.extend(v);
        o
    };
    let mut search = tlv(0x04, b"");
    search.extend([0x0a, 1, 0, 0x0a, 1, 0, 0x02, 1, 0, 0x02, 1, 0, 0x01, 1, 0]); // base, never deref, no limits, values too
    search.extend(tlv(0x87, b"objectClass"));
    search.extend(tlv(0x30, &tlv(0x04, ATTR)));
    let mut msg = vec![0x02, 1, 1];
    msg.extend(tlv(0x63, &search));
    tlv(0x30, &msg)
}

/// The first value in an LDAP answer that starts with `DC=`: `DC=corp,DC=example` gives `corp.example`.
/// The byte before a value is the low byte of its BER length, in every length form.
fn domain_in(answer: &[u8]) -> Option<String> {
    let at = answer.windows(3).position(|w| w.eq_ignore_ascii_case(b"DC="))?;
    let len = *answer.get(at.checked_sub(1)?)? as usize;
    let dn = std::str::from_utf8(answer.get(at..at + len)?).ok()?;
    let labels: Vec<&str> = dn.split(',').map_while(|p| p.get(..3).filter(|k| k.eq_ignore_ascii_case("DC=")).map(|_| &p[3..])).collect();
    crate::scope::org::canonical_name(&labels.join(".")).filter(|d| d.contains('.'))
}

async fn ad_domain(ip: IpAddr, port: u16) -> io::Result<String> {
    let mut s = TcpStream::connect(SocketAddr::new(ip, port)).await?;
    s.write_all(&root_dse_request()).await?;
    let mut got = Vec::new();
    let mut buf = [0u8; 2048];
    while got.len() < 16 * 1024 {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        got.extend(&buf[..n]);
        // the server keeps the connection open: stop at the value, not at the end of the stream
        if let Some(d) = domain_in(&got) {
            return Ok(d);
        }
    }
    domain_in(&got).ok_or_else(|| bad("no defaultNamingContext"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn ssh(i: &str, port: u16, alg: &str) -> Print {
        Print::SshKey { ip: ip(i), port, alg: alg.into(), md5: "00".into() }
    }

    fn assets(prints: &[Print]) -> Assets {
        Assets { prints: prints.iter().cloned().collect(), ..Assets::default() }
    }

    #[test]
    fn md5_vectors() {
        let h = |s: &str| hex::encode(md5(s.as_bytes()));
        assert_eq!(h(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(h("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(h("12345678901234567890123456789012345678901234567890123456789012345678901234567890"), "57edf4a22be3c955ac49da2e2107b67a");
    }

    #[test]
    fn the_plan_asks_only_recorded_ports_and_stays_small() {
        let me = "192.168.7.10";
        let cert = |i: &str, port: u16| Print::Cert { ip: ip(i), port, sha256: "ab".into() };
        let a = assets(&[ssh(me, 22, "ED25519"), ssh(me, 22, "RSA"), ssh("192.168.7.11", 2222, "RSA"), cert(me, 443), cert(me, 3389), Print::AdDomain { ip: ip(me), domain: "acme.example".into() }]);
        let loud = plan(ip(me), &[&a], Mode::Loud);
        assert_eq!(describe(&loud), "ssh/22, https/443, ldap/389", "one of each kind, not a second SSH port; 3389 speaks no HTTP");
        assert_eq!(loud[0], Check::Ssh { port: 22, algs: ["ED25519", "RSA"].iter().map(|s| s.to_string()).collect() });
        assert_eq!(describe(&plan(ip(me), &[&a], Mode::Stealth)), "ssh/22", "stealth: one connection");
        assert!(plan(ip(me), &[&Assets::default()], Mode::Loud).is_empty(), "nothing recorded, nothing asked");
    }

    fn blob() -> Vec<u8> {
        let mut b = Vec::new();
        put_str(&mut b, b"ssh-ed25519");
        put_str(&mut b, &[7u8; 32]);
        b
    }

    /// An SSH server that speaks just enough: banner, KEXINIT, and the host key in the reply.
    async fn fake_ssh(kex: &'static str) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(b"welcome\r\nSSH-2.0-fake\r\n").await.unwrap();
            let mut line = Vec::new();
            while line.last() != Some(&b'\n') {
                line.push(s.read_u8().await.unwrap());
            }
            let client = read_packet(&mut s).await.unwrap();
            assert_eq!(client[0], MSG_KEXINIT);
            let (_, at) = take_str(&client, 17).unwrap();
            assert_eq!(take_str(&client, at).unwrap().0, b"ssh-ed25519", "only the recorded key type is asked for");
            let mut p = vec![MSG_KEXINIT];
            p.extend([0u8; 16]);
            put_str(&mut p, kex.as_bytes());
            p.extend([0u8; 41]);
            s.write_all(&packet(&p)).await.unwrap();
            assert_eq!(read_packet(&mut s).await.unwrap()[0], MSG_KEX_INIT);
            s.write_all(&packet(&[2, 0, 0, 0, 0])).await.unwrap(); // SSH_MSG_IGNORE is skipped
            let mut r = vec![MSG_KEX_REPLY];
            put_str(&mut r, &blob());
            s.write_all(&packet(&r)).await.unwrap();
        });
        port
    }

    #[tokio::test]
    async fn the_host_key_is_read_from_the_key_exchange() {
        let want = md5(&blob()).iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(":");
        for kex in ["curve25519-sha256,x", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"] {
            let port = fake_ssh(kex).await;
            let got = run(ip("127.0.0.1"), &[Check::Ssh { port, algs: ["ED25519".to_string()].into() }], |_| false).await;
            assert_eq!(got, (vec![Print::SshKey { ip: ip("127.0.0.1"), port, alg: "ED25519".into(), md5: want.clone() }], 1), "{}", kex);
        }
    }

    #[tokio::test]
    async fn the_ad_domain_is_read_from_the_root_dse_and_the_check_stops_when_it_is_enough() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = vec![0u8; root_dse_request().len()];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(b, root_dse_request());
            s.write_all(b"\x30\x40\x02\x01\x01\x64\x30\x04\x00\x04\x14defaultNamingContext\x31\x14\x04\x12DC=acme,DC=example\x30\x0c\x02\x01\x01\x65\x07\x0a\x01\x00").await.unwrap();
        });
        // a closed port first: no evidence, the next check still runs; the third is never made
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let checks = [Check::Ldap { port: closed }, Check::Ldap { port }, Check::Ssh { port: closed, algs: BTreeSet::new() }];
        let (seen, made) = run(ip("127.0.0.1"), &checks, |s| !s.is_empty()).await;
        assert_eq!((seen, made), (vec![Print::AdDomain { ip: ip("127.0.0.1"), domain: "acme.example".into() }], 2));
        assert_eq!(domain_in(b"nothing here"), None);
    }
}

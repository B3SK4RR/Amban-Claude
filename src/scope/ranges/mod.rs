//! Bundled CDN/cloud/SaaS/hosting range snapshots (`include_bytes!`, flate2), hostname suffixes and
//! MX/NS provider patterns. `refresh` re-downloads the stable feeds from `beskar doctor --heal`,
//! never during a stealth hunt. A refreshed provider replaces its snapshot lines the next time the
//! set is built; a running hunt keeps its set.
use crate::net::endpoints;
use flate2::read::GzDecoder;
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The bundled snapshot (regenerate with the ignored `regenerate_snapshot` test).
static SNAPSHOT_GZ: &[u8] = include_bytes!("snapshot.txt.gz");

/// A set of provider ranges with longest-prefix lookup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RangeSet {
    providers: Vec<String>,
    v4: BTreeMap<u8, HashMap<u32, u16>>,
    v6: BTreeMap<u8, HashMap<u128, u16>>,
    count: usize,
}

impl RangeSet {
    pub fn new() -> RangeSet {
        RangeSet::default()
    }

    fn provider_idx(&mut self, provider: &str) -> u16 {
        match self.providers.iter().position(|p| p == provider) {
            Some(i) => i as u16,
            None => {
                self.providers.push(provider.to_string());
                (self.providers.len() - 1) as u16
            }
        }
    }

    /// Add one range. The same prefix inserted twice keeps the later provider.
    pub fn insert(&mut self, provider: &str, net: IpNet) {
        let idx = self.provider_idx(provider);
        let new = match net.trunc() {
            IpNet::V4(n) => self.v4.entry(n.prefix_len()).or_default().insert(u32::from(n.network()), idx).is_none(),
            IpNet::V6(n) => self.v6.entry(n.prefix_len()).or_default().insert(u128::from(n.network()), idx).is_none(),
        };
        if new {
            self.count += 1;
        }
    }

    /// The provider of the most specific range containing `ip`.
    pub fn lookup(&self, ip: IpAddr) -> Option<&str> {
        let idx = match ip.to_canonical() {
            IpAddr::V4(a) => {
                let a = u32::from(a);
                self.v4.iter().rev().find_map(|(len, m)| m.get(&mask32(a, *len)).copied())
            }
            IpAddr::V6(a) => {
                let a = u128::from(a);
                self.v6.iter().rev().find_map(|(len, m)| m.get(&mask128(a, *len)).copied())
            }
        }?;
        self.providers.get(idx as usize).map(|s| s.as_str())
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Every `(provider, range)`, sorted by provider then range.
    pub fn entries(&self) -> Vec<(String, IpNet)> {
        let mut out = Vec::with_capacity(self.count);
        for (len, m) in &self.v4 {
            for (net, idx) in m {
                if let Ok(n) = ipnet::Ipv4Net::new((*net).into(), *len) {
                    out.push((self.providers[*idx as usize].clone(), IpNet::V4(n)));
                }
            }
        }
        for (len, m) in &self.v6 {
            for (net, idx) in m {
                if let Ok(n) = ipnet::Ipv6Net::new((*net).into(), *len) {
                    out.push((self.providers[*idx as usize].clone(), IpNet::V6(n)));
                }
            }
        }
        out.sort();
        out
    }

    /// Parse `provider cidr` lines (`#` comments and blank lines ignored).
    pub fn parse(text: &str) -> Result<RangeSet, String> {
        let mut set = RangeSet::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut it = line.split_whitespace();
            let (Some(p), Some(c), None) = (it.next(), it.next(), it.next()) else {
                return Err(format!("line {}: expected `provider cidr`, got {:?}", n + 1, line));
            };
            if !p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
                return Err(format!("line {}: bad provider name {:?}", n + 1, p));
            }
            let net: IpNet = c.parse().map_err(|_| format!("line {}: bad CIDR {:?}", n + 1, c))?;
            set.insert(p, net);
        }
        Ok(set)
    }

    /// `provider cidr` lines, sorted (the snapshot / refresh file format).
    pub fn to_text(&self) -> String {
        self.entries().into_iter().map(|(p, n)| format!("{} {}\n", p, n)).collect()
    }

    /// The bundled snapshot, with each provider that has a refreshed file replaced by it.
    pub fn build(snapshot: &str, refreshed: &[(String, String)]) -> Result<RangeSet, String> {
        let replaced: BTreeSet<&str> = refreshed.iter().map(|(p, _)| p.as_str()).collect();
        let base = RangeSet::parse(snapshot)?;
        let mut set = RangeSet::new();
        for (p, n) in base.entries() {
            if !replaced.contains(p.as_str()) {
                set.insert(&p, n);
            }
        }
        for (p, text) in refreshed {
            for (q, n) in RangeSet::parse(text)?.entries() {
                if &q == p {
                    set.insert(&q, n);
                }
            }
        }
        Ok(set)
    }
}

fn mask32(a: u32, len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        a & (u32::MAX << (32 - u32::from(len)))
    }
}

fn mask128(a: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        a & (u128::MAX << (128 - u32::from(len)))
    }
}

/// The decompressed bundled snapshot.
pub fn snapshot_text() -> String {
    let mut s = String::new();
    // the snapshot is ours and built in; a corrupt one is a build bug, so fall back to empty
    if GzDecoder::new(SNAPSHOT_GZ).read_to_string(&mut s).is_err() {
        s.clear();
    }
    s
}

/// Where `refresh` writes: `<data>/ranges`.
pub fn refreshed_dir() -> PathBuf {
    crate::store::data_dir().join("ranges")
}

/// `(provider, text)` for every `<dir>/<provider>.txt`.
pub fn read_refreshed(dir: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.extension().and_then(|e| e.to_str()) != Some("txt") {
                continue;
            }
            let Some(provider) = p.file_stem().and_then(|s| s.to_str()) else { continue };
            if let Ok(t) = std::fs::read_to_string(&p) {
                out.push((provider.to_string(), t));
            }
        }
    }
    out
}

/// The process-wide set: snapshot plus refreshed providers, built once.
pub fn bundled() -> &'static RangeSet {
    static CELL: OnceLock<RangeSet> = OnceLock::new();
    CELL.get_or_init(|| {
        let snap = snapshot_text();
        RangeSet::build(&snap, &read_refreshed(&refreshed_dir()))
            .or_else(|_| RangeSet::build(&snap, &[]))
            .unwrap_or_default()
    })
}

/// The provider an address belongs to, if it is in a bundled range.
pub fn provider_of(ip: IpAddr) -> Option<&'static str> {
    bundled().lookup(ip)
}

/// SaaS, hosting, CDN and cloud hostname suffixes.
static NAME_SUFFIXES: &[(&str, &str)] = &[
    ("cloudfront.net", "cloudfront"),
    ("amazonaws.com", "aws"),
    ("awsapprunner.com", "aws"),
    ("elasticbeanstalk.com", "aws"),
    ("awsglobalaccelerator.com", "aws"),
    ("azurewebsites.net", "azure"),
    ("cloudapp.net", "azure"),
    ("cloudapp.azure.com", "azure"),
    ("azureedge.net", "azure"),
    ("azurefd.net", "azure"),
    ("azure-api.net", "azure"),
    ("azurestaticapps.net", "azure"),
    ("azurecontainerapps.io", "azure"),
    ("trafficmanager.net", "azure"),
    ("blob.core.windows.net", "azure"),
    ("web.core.windows.net", "azure"),
    ("github.io", "github"),
    ("githubusercontent.com", "github"),
    ("vercel.app", "vercel"),
    ("now.sh", "vercel"),
    ("netlify.app", "netlify"),
    ("netlify.com", "netlify"),
    ("herokuapp.com", "heroku"),
    ("herokudns.com", "heroku"),
    ("myshopify.com", "shopify"),
    ("shopifypreview.com", "shopify"),
    ("zendesk.com", "zendesk"),
    ("atlassian.net", "atlassian"),
    ("hubspotpagebuilder.com", "hubspot"),
    ("hs-sites.com", "hubspot"),
    ("force.com", "salesforce"),
    ("my.salesforce.com", "salesforce"),
    ("appspot.com", "gcp"),
    ("googleusercontent.com", "gcp"),
    ("firebaseapp.com", "gcp"),
    ("web.app", "gcp"),
    ("run.app", "gcp"),
    ("cloudfunctions.net", "gcp"),
    ("pages.dev", "cloudflare"),
    ("workers.dev", "cloudflare"),
    ("cdn.cloudflare.net", "cloudflare"),
    ("cloudflaressl.com", "cloudflare"),
    ("akamaiedge.net", "akamai"),
    ("akamaized.net", "akamai"),
    ("akamaihd.net", "akamai"),
    ("edgekey.net", "akamai"),
    ("edgesuite.net", "akamai"),
    ("fastly.net", "fastly"),
    ("fastlylb.net", "fastly"),
    ("digitaloceanspaces.com", "digitalocean"),
    ("ondigitalocean.app", "digitalocean"),
    ("linodeobjects.com", "linode"),
    ("oraclecloud.com", "oracle"),
    ("wpengine.com", "wpengine"),
    ("wpenginepowered.com", "wpengine"),
    ("squarespace.com", "squarespace"),
    ("wixsite.com", "wix"),
    ("webflow.io", "webflow"),
    ("ghost.io", "ghost"),
    ("readthedocs.io", "readthedocs"),
    ("gitbook.io", "gitbook"),
    ("statuspage.io", "atlassian"),
    ("freshdesk.com", "freshworks"),
    ("helpscoutdocs.com", "helpscout"),
    ("unbouncepages.com", "unbounce"),
    ("bitbucket.io", "atlassian"),
];

/// MX provider patterns: SaaS mail.
static MX_PATTERNS: &[(&str, &str)] = &[
    ("google.com", "google-mail"),
    ("googlemail.com", "google-mail"),
    ("protection.outlook.com", "microsoft-mail"),
    ("outlook.com", "microsoft-mail"),
    ("pphosted.com", "proofpoint"),
    ("ppe-hosted.com", "proofpoint"),
    ("mimecast.com", "mimecast"),
    ("mimecast-offshore.com", "mimecast"),
    ("messagelabs.com", "broadcom-mail"),
    ("barracudanetworks.com", "barracuda"),
    ("mailgun.org", "mailgun"),
    ("sendgrid.net", "sendgrid"),
    ("zoho.com", "zoho-mail"),
    ("zoho.eu", "zoho-mail"),
    ("icloud.com", "apple-mail"),
    ("yandex.net", "yandex-mail"),
];

/// Shared NS provider patterns: a substring of the NS host, or a suffix.
static NS_SUFFIXES: &[(&str, &str)] = &[
    ("ns.cloudflare.com", "cloudflare"),
    ("domaincontrol.com", "godaddy"),
    ("nsone.net", "ns1"),
    ("googledomains.com", "google"),
    ("google.com", "google"),
    ("dnsmadeeasy.com", "dnsmadeeasy"),
    ("dynect.net", "dyn"),
    ("akam.net", "akamai"),
    ("registrar-servers.com", "namecheap"),
    ("name-services.com", "enom"),
    ("dnsimple.com", "dnsimple"),
    ("dnsimple-edge.net", "dnsimple"),
    ("gandi.net", "gandi"),
    ("ovh.net", "ovh"),
    ("hetzner.com", "hetzner"),
    ("your-server.de", "hetzner"),
    ("digitalocean.com", "digitalocean"),
    ("linode.com", "linode"),
    ("wixdns.net", "wix"),
    ("squarespacedns.com", "squarespace"),
    ("vercel-dns.com", "vercel"),
    ("netlify.com", "netlify"),
    ("hostgator.com", "hostgator"),
    ("bluehost.com", "bluehost"),
    ("worldnic.com", "networksolutions"),
    ("cscdns.net", "csc"),
    ("markmonitor.com", "markmonitor"),
];

/// Substring patterns for NS hosts whose suffix varies (`ns-123.awsdns-45.co.uk`).
static NS_INFIXES: &[(&str, &str)] = &[(".awsdns-", "aws"), ("ultradns.", "ultradns"), (".azure-dns.", "azure")];

fn suffix_match(name: &str, table: &'static [(&'static str, &'static str)]) -> Option<&'static str> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    table.iter().find(|(s, _)| super::generic::under(&n, s) && n != *s).map(|(_, p)| *p)
}

/// The provider a hostname suffix belongs to: SaaS/hosting/CDN suffixes, SaaS MX hosts and shared
/// NS hosts.
pub fn provider_of_name(name: &str) -> Option<&'static str> {
    suffix_match(name, NAME_SUFFIXES).or_else(|| mx_provider(name)).or_else(|| ns_provider(name))
}

/// The SaaS mail provider of an MX host, if it is one.
pub fn mx_provider(host: &str) -> Option<&'static str> {
    suffix_match(host, MX_PATTERNS)
}

/// The shared DNS provider of an NS host, if it is one (never an org link).
pub fn ns_provider(host: &str) -> Option<&'static str> {
    let n = host.trim().trim_end_matches('.').to_ascii_lowercase();
    suffix_match(&n, NS_SUFFIXES).or_else(|| NS_INFIXES.iter().find(|(s, _)| n.contains(s)).map(|(_, p)| *p))
}

// ---------------------------------------------------------------------------------------------
// Feeds: parsers with schema validation, and the refresh itself.
// ---------------------------------------------------------------------------------------------

type Ranges = Vec<(String, IpNet)>;

fn cidr(s: &str) -> Result<IpNet, String> {
    s.trim().parse::<IpNet>().map(|n| n.trunc()).map_err(|_| format!("bad CIDR {:?}", s))
}

fn json(text: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(text).map_err(|e| format!("not JSON: {}", e))
}

/// Cloudflare `ips-v4` / `ips-v6`: one CIDR per line.
pub fn parse_cloudflare(text: &str) -> Result<Ranges, String> {
    text.lines().map(str::trim).filter(|l| !l.is_empty()).map(|l| Ok(("cloudflare".to_string(), cidr(l)?))).collect()
}

/// AWS `ip-ranges.json`: everything is `aws`, CloudFront prefixes are `cloudfront`.
pub fn parse_aws(text: &str) -> Result<Ranges, String> {
    let v = json(text)?;
    let mut out = Vec::new();
    for (list, key) in [("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")] {
        let arr = v.get(list).and_then(|a| a.as_array()).ok_or_else(|| format!("aws: no `{}` array", list))?;
        for p in arr {
            let c = p.get(key).and_then(|c| c.as_str()).ok_or_else(|| format!("aws: entry without `{}`", key))?;
            let svc = p.get("service").and_then(|s| s.as_str()).unwrap_or("");
            out.push((if svc == "CLOUDFRONT" { "cloudfront" } else { "aws" }.to_string(), cidr(c)?));
        }
    }
    Ok(out)
}

/// Google Cloud `cloud.json`.
pub fn parse_gcp(text: &str) -> Result<Ranges, String> {
    let v = json(text)?;
    let arr = v.get("prefixes").and_then(|a| a.as_array()).ok_or("gcp: no `prefixes` array")?;
    arr.iter()
        .map(|p| {
            let c = p.get("ipv4Prefix").or_else(|| p.get("ipv6Prefix")).and_then(|c| c.as_str()).ok_or("gcp: entry without a prefix")?;
            Ok(("gcp".to_string(), cidr(c)?))
        })
        .collect()
}

/// Oracle Cloud `public_ip_ranges.json`.
pub fn parse_oracle(text: &str) -> Result<Ranges, String> {
    let v = json(text)?;
    let regions = v.get("regions").and_then(|a| a.as_array()).ok_or("oracle: no `regions` array")?;
    let mut out = Vec::new();
    for r in regions {
        for c in r.get("cidrs").and_then(|a| a.as_array()).ok_or("oracle: region without `cidrs`")? {
            let s = c.get("cidr").and_then(|s| s.as_str()).ok_or("oracle: entry without `cidr`")?;
            out.push(("oracle".to_string(), cidr(s)?));
        }
    }
    Ok(out)
}

/// Fastly `public-ip-list`.
pub fn parse_fastly(text: &str) -> Result<Ranges, String> {
    let v = json(text)?;
    let mut out = Vec::new();
    for key in ["addresses", "ipv6_addresses"] {
        for c in v.get(key).and_then(|a| a.as_array()).ok_or_else(|| format!("fastly: no `{}` array", key))? {
            out.push(("fastly".to_string(), cidr(c.as_str().ok_or("fastly: non-string entry")?)?));
        }
    }
    Ok(out)
}

/// RFC 8805 geofeed CSV (DigitalOcean, Linode): the first column is the prefix.
pub fn parse_geofeed(provider: &str, text: &str) -> Result<Ranges, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| Ok((provider.to_string(), cidr(l.split(',').next().unwrap_or(""))?)))
        .collect()
}

/// RIPEstat `announced-prefixes` for one ASN.
pub fn parse_ripestat(provider: &str, text: &str) -> Result<Ranges, String> {
    let v = json(text)?;
    if v.get("status").and_then(|s| s.as_str()) != Some("ok") {
        return Err("ripestat: status is not ok".into());
    }
    let arr = v.pointer("/data/prefixes").and_then(|a| a.as_array()).ok_or("ripestat: no data.prefixes array")?;
    arr.iter()
        .map(|p| Ok((provider.to_string(), cidr(p.get("prefix").and_then(|s| s.as_str()).ok_or("ripestat: entry without `prefix`")?)?)))
        .collect()
}

/// One feed: the `net::endpoints` id, an optional query, the parser and the minimum number of
/// ranges a sane answer has (fewer means the feed changed shape).
pub struct Feed {
    pub endpoint: &'static str,
    pub query: &'static str,
    pub provider: &'static str,
    pub min: usize,
    pub parse: fn(&str) -> Result<Ranges, String>,
}

fn p_do(t: &str) -> Result<Ranges, String> {
    parse_geofeed("digitalocean", t)
}
fn p_linode(t: &str) -> Result<Ranges, String> {
    parse_geofeed("linode", t)
}
fn p_akamai(t: &str) -> Result<Ranges, String> {
    parse_ripestat("akamai", t)
}
fn p_ovh(t: &str) -> Result<Ranges, String> {
    parse_ripestat("ovh", t)
}
fn p_hetzner(t: &str) -> Result<Ranges, String> {
    parse_ripestat("hetzner", t)
}
fn p_azure(t: &str) -> Result<Ranges, String> {
    parse_ripestat("azure", t)
}

/// Every feed with a stable URL. Azure's ServiceTags URL rotates weekly, so Azure comes from
/// Microsoft's announced prefixes (AS8075) instead.
pub static FEEDS: &[Feed] = &[
    Feed { endpoint: "ranges-cloudflare-v4", query: "", provider: "cloudflare", min: 10, parse: parse_cloudflare },
    Feed { endpoint: "ranges-cloudflare-v6", query: "", provider: "cloudflare", min: 3, parse: parse_cloudflare },
    Feed { endpoint: "ranges-aws", query: "", provider: "aws", min: 1000, parse: parse_aws },
    Feed { endpoint: "ranges-gcp", query: "", provider: "gcp", min: 100, parse: parse_gcp },
    Feed { endpoint: "ranges-oracle", query: "", provider: "oracle", min: 50, parse: parse_oracle },
    Feed { endpoint: "ranges-digitalocean", query: "", provider: "digitalocean", min: 100, parse: p_do },
    Feed { endpoint: "ranges-linode", query: "", provider: "linode", min: 50, parse: p_linode },
    Feed { endpoint: "ranges-fastly", query: "", provider: "fastly", min: 10, parse: parse_fastly },
    Feed { endpoint: "ranges-ripestat", query: "?resource=AS20940", provider: "akamai", min: 50, parse: p_akamai },
    Feed { endpoint: "ranges-ripestat", query: "?resource=AS16276", provider: "ovh", min: 50, parse: p_ovh },
    Feed { endpoint: "ranges-ripestat", query: "?resource=AS24940", provider: "hetzner", min: 10, parse: p_hetzner },
    Feed { endpoint: "ranges-ripestat", query: "?resource=AS8075", provider: "azure", min: 50, parse: p_azure },
];

/// The URL of a feed.
pub fn feed_url(f: &Feed) -> Option<String> {
    endpoints::get(f.endpoint).map(|e| format!("{}{}", e.url, f.query))
}

/// Parse every feed body and group the result by provider. A provider is returned only when every
/// one of its feeds parsed and met its minimum (a half-refreshed provider would lose ranges).
pub fn assemble(bodies: &[(&Feed, Result<String, String>)]) -> (BTreeMap<String, RangeSet>, Vec<String>) {
    let mut ok: BTreeMap<String, RangeSet> = BTreeMap::new();
    let mut failed: BTreeSet<String> = BTreeSet::new();
    let mut errors = Vec::new();
    for (f, body) in bodies {
        let parsed = body.as_ref().map_err(|e| e.clone()).and_then(|b| (f.parse)(b)).and_then(|r| {
            if r.len() < f.min {
                Err(format!("only {} ranges (expected ≥ {})", r.len(), f.min))
            } else {
                Ok(r)
            }
        });
        match parsed {
            Ok(r) => {
                let set = ok.entry(f.provider.to_string()).or_default();
                for (p, n) in r {
                    set.insert(&p, n);
                }
            }
            Err(e) => {
                errors.push(format!("{} {}: {}", f.provider, f.endpoint, e));
                failed.insert(f.provider.to_string());
            }
        }
    }
    ok.retain(|p, _| !failed.contains(p));
    (ok, errors)
}

/// Write each provider's set to `<dir>/<provider>.txt` (via a temp file and rename).
pub fn write_refreshed(dir: &Path, sets: &BTreeMap<String, RangeSet>) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for (p, set) in sets {
        let tmp = dir.join(format!(".{}.txt.tmp", p));
        std::fs::write(&tmp, set.to_text())?;
        std::fs::rename(&tmp, dir.join(format!("{}.txt", p)))?;
    }
    Ok(())
}

/// The 20 MiB cap on one feed body.
pub const MAX_FEED_BYTES: usize = 20 * 1024 * 1024;

async fn fetch(client: &reqwest::Client, url: &str) -> Result<String, String> {
    if !url.starts_with("https://") {
        return Err(format!("{} is not https", url));
    }
    let mut resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > MAX_FEED_BYTES {
            return Err(format!("body over {} bytes", MAX_FEED_BYTES));
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| "body is not UTF-8".to_string())
}

/// Re-download the feeds with stable URLs (TLS, 20 MiB cap, schema validation) into
/// `<data>/ranges/`. Providers whose feeds all validated are replaced; the rest keep the snapshot.
/// Runs on its own thread and runtime, so it works from sync or async code.
pub fn refresh() -> Result<(), String> {
    let dir = refreshed_dir();
    let handle = std::thread::Builder::new()
        .name("beskar-ranges".into())
        .spawn(move || -> Result<(), String> {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
            rt.block_on(async {
                let client = reqwest::Client::builder()
                    .https_only(true)
                    .timeout(std::time::Duration::from_secs(60))
                    .user_agent("beskar-ranges")
                    .build()
                    .map_err(|e| e.to_string())?;
                let mut bodies = Vec::new();
                for f in FEEDS {
                    let body = match feed_url(f) {
                        Some(u) => fetch(&client, &u).await,
                        None => Err(format!("no endpoint {}", f.endpoint)),
                    };
                    bodies.push((f, body));
                }
                let (sets, errors) = assemble(&bodies);
                write_refreshed(&dir, &sets).map_err(|e| format!("cannot write {}: {}", dir.display(), e))?;
                if errors.is_empty() {
                    Ok(())
                } else {
                    Err(format!("refreshed {} provider(s); kept the snapshot for: {}", sets.len(), errors.join("; ")))
                }
            })
        })
        .map_err(|e| e.to_string())?;
    handle.join().map_err(|_| "range refresh thread panicked".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scope/ranges").join(name);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e))
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn longest_prefix_wins() {
        let mut s = RangeSet::new();
        s.insert("aws", "13.32.0.0/12".parse().unwrap());
        s.insert("cloudfront", "13.32.0.0/15".parse().unwrap());
        s.insert("cloudflare", "2606:4700::/32".parse().unwrap());
        assert_eq!(s.lookup(ip("13.33.1.1")), Some("cloudfront"));
        assert_eq!(s.lookup(ip("13.40.1.1")), Some("aws"));
        assert_eq!(s.lookup(ip("13.48.0.1")), None);
        assert_eq!(s.lookup(ip("2606:4700:10::6816:1")), Some("cloudflare"));
        assert_eq!(s.lookup(ip("::ffff:13.33.1.1")), Some("cloudfront"), "IPv4-mapped folds to IPv4");
        assert_eq!(s.len(), 3);
        let round = RangeSet::parse(&s.to_text()).unwrap();
        assert_eq!(round.entries(), s.entries());
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(RangeSet::parse("aws 13.32.0.0/12\n# comment\n\n").is_ok());
        assert!(RangeSet::parse("aws not-a-cidr").is_err());
        assert!(RangeSet::parse("AWS 13.32.0.0/12").is_err());
        assert!(RangeSet::parse("aws 13.32.0.0/12 extra").is_err());
    }

    #[test]
    fn the_bundled_snapshot_loads_and_knows_the_big_providers() {
        let s = RangeSet::parse(&snapshot_text()).unwrap();
        assert!(s.len() > 1000, "snapshot has {} ranges", s.len());
        assert_eq!(s.lookup(ip("104.16.132.229")), Some("cloudflare"));
        assert_eq!(s.lookup(ip("2606:4700::6810:84e5")), Some("cloudflare"));
        for p in ["aws", "cloudfront", "gcp", "azure", "oracle", "digitalocean", "linode", "ovh", "hetzner", "akamai", "fastly", "cloudflare"] {
            assert!(s.entries().iter().any(|(q, _)| q == p), "snapshot has no {} ranges", p);
        }
        assert_eq!(s.lookup(ip("10.129.100.177")), None);
        assert_eq!(s.lookup(ip("172.30.77.10")), None);
    }

    #[test]
    fn a_refreshed_provider_replaces_its_snapshot_lines() {
        let snap = "aws 13.32.0.0/12\ncloudflare 104.16.0.0/13\n";
        let set = RangeSet::build(snap, &[("aws".into(), "aws 3.0.0.0/9\ngcp 8.8.8.0/24\n".into())]).unwrap();
        assert_eq!(set.lookup(ip("13.33.0.1")), None, "old aws lines gone");
        assert_eq!(set.lookup(ip("3.1.1.1")), Some("aws"));
        assert_eq!(set.lookup(ip("104.16.0.1")), Some("cloudflare"));
        assert_eq!(set.lookup(ip("8.8.8.8")), None, "a refreshed file only speaks for its own provider");
    }

    #[test]
    fn feed_parsers_on_fixtures() {
        let cf = parse_cloudflare(&fixture("cloudflare-ips-v4.txt")).unwrap();
        assert!(cf.iter().any(|(_, n)| n.to_string() == "104.16.0.0/13"));
        let aws = parse_aws(&fixture("aws-ip-ranges.json")).unwrap();
        assert!(aws.iter().any(|(p, n)| p == "cloudfront" && n.to_string() == "13.32.0.0/15"));
        assert!(aws.iter().any(|(p, n)| p == "aws" && n.to_string() == "205.251.192.0/21"));
        assert!(aws.iter().any(|(p, n)| p == "aws" && n.to_string().starts_with("2600:1f")));
        let gcp = parse_gcp(&fixture("gcp-cloud.json")).unwrap();
        assert_eq!(gcp.len(), 3);
        let oracle = parse_oracle(&fixture("oracle-public-ip-ranges.json")).unwrap();
        assert_eq!(oracle.len(), 3);
        let fastly = parse_fastly(&fixture("fastly-public-ip-list.json")).unwrap();
        assert!(fastly.iter().any(|(_, n)| n.to_string() == "151.101.0.0/16"));
        let dof = parse_geofeed("digitalocean", &fixture("digitalocean-geofeed.csv")).unwrap();
        assert_eq!(dof.len(), 3);
        let rs = parse_ripestat("akamai", &fixture("ripestat-AS20940.json")).unwrap();
        assert_eq!(rs.len(), 3);
        assert!(rs.iter().all(|(p, _)| p == "akamai"));
    }

    #[test]
    fn feed_schema_changes_are_rejected() {
        assert!(parse_aws("{\"prefix\": []}").is_err());
        assert!(parse_aws("not json").is_err());
        assert!(parse_gcp("{\"prefixes\": [{\"service\": \"x\"}]}").is_err());
        assert!(parse_ripestat("akamai", "{\"status\": \"error\"}").is_err());
        assert!(parse_cloudflare("104.16.0.0/13\n<html>").is_err());
        // a provider is kept only when every one of its feeds validated and met its minimum
        let cf4 = &FEEDS[0];
        let cf6 = &FEEDS[1];
        let aws = &FEEDS[2];
        let bodies = vec![
            (cf4, Ok(fixture("cloudflare-ips-v4.txt"))),
            (cf6, Err("HTTP 503".to_string())),
            (aws, Ok("{\"prefixes\": [], \"ipv6_prefixes\": []}".to_string())),
        ];
        let (sets, errors) = assemble(&bodies);
        assert!(sets.is_empty(), "cloudflare lost a feed, aws is below its minimum: {:?}", sets.keys().collect::<Vec<_>>());
        // the 4-range v4 fixture is below cloudflare's minimum of 10 too
        assert_eq!(errors.len(), 3, "{:?}", errors);
        // a complete provider is kept
        let big: String = (0..12).map(|i| format!("104.{}.0.0/16\n", i)).collect();
        let (sets, errors) = assemble(&[(cf4, Ok(big)), (cf6, Ok("2606:4700::/32\n2803:f800::/32\n2405:b500::/32\n".to_string()))]);
        assert!(errors.is_empty(), "{:?}", errors);
        assert_eq!(sets["cloudflare"].len(), 15);
    }

    #[test]
    fn refreshed_files_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let mut sets = BTreeMap::new();
        let mut cf = RangeSet::new();
        cf.insert("cloudflare", "104.16.0.0/13".parse().unwrap());
        sets.insert("cloudflare".to_string(), cf);
        write_refreshed(dir.path(), &sets).unwrap();
        let read = read_refreshed(dir.path());
        assert_eq!(read, vec![("cloudflare".to_string(), "cloudflare 104.16.0.0/13\n".to_string())]);
    }

    #[test]
    fn every_feed_has_an_endpoint() {
        for f in FEEDS {
            let u = feed_url(f).unwrap_or_else(|| panic!("{} has no endpoint", f.endpoint));
            assert!(u.starts_with("https://"), "{}", u);
        }
    }

    #[test]
    fn name_suffixes_mx_and_ns() {
        assert_eq!(provider_of_name("d111abcdef8.cloudfront.net"), Some("cloudfront"));
        assert_eq!(provider_of_name("client.azurewebsites.net"), Some("azure"));
        assert_eq!(provider_of_name("client.github.io"), Some("github"));
        assert_eq!(provider_of_name("shop.myshopify.com"), Some("shopify"));
        assert_eq!(provider_of_name("acme.atlassian.net"), Some("atlassian"));
        assert_eq!(provider_of_name("acme.zendesk.com"), Some("zendesk"));
        assert_eq!(provider_of_name("cloudfront.net"), None, "the suffix itself is not a tenant");
        assert_eq!(mx_provider("client-com.mail.protection.outlook.com"), Some("microsoft-mail"));
        assert_eq!(mx_provider("aspmx.l.google.com"), Some("google-mail"));
        assert_eq!(mx_provider("mx0a-00112233.pphosted.com"), Some("proofpoint"));
        assert_eq!(ns_provider("ns-123.awsdns-45.com"), Some("aws"));
        assert_eq!(ns_provider("ns-1.awsdns-01.co.uk."), Some("aws"));
        assert_eq!(ns_provider("kim.ns.cloudflare.com"), Some("cloudflare"));
        assert_eq!(ns_provider("ns1-05.azure-dns.com"), Some("azure"));
        assert_eq!(ns_provider("ns07.domaincontrol.com"), Some("godaddy"));
        assert_eq!(ns_provider("ns1.forge.lab"), None);
        assert_eq!(provider_of_name("www.forge.lab"), None);
        assert_eq!(provider_of_name("ns-123.awsdns-45.com"), Some("aws"));
    }

    /// Rebuild `snapshot.txt.gz` from raw feed bodies saved in `$BESKAR_RANGES_RAW` (one file per
    /// feed, named after `raw_name`). Run by hand: `cargo test regenerate_snapshot -- --ignored`.
    #[test]
    #[ignore]
    fn regenerate_snapshot() {
        let Ok(raw) = std::env::var("BESKAR_RANGES_RAW") else {
            eprintln!("set BESKAR_RANGES_RAW to the directory with the raw feed bodies");
            return;
        };
        let raw = PathBuf::from(raw);
        let bodies: Vec<(&Feed, Result<String, String>)> = FEEDS.iter().map(|f| (f, std::fs::read_to_string(raw.join(raw_name(f))).map_err(|e| e.to_string()))).collect();
        let (sets, errors) = assemble(&bodies);
        assert!(errors.is_empty(), "{:?}", errors);
        let mut all = RangeSet::new();
        for set in sets.values() {
            for (p, n) in set.entries() {
                all.insert(&p, n);
            }
        }
        let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/scope/ranges/snapshot.txt.gz");
        let f = std::fs::File::create(&out).unwrap();
        let mut gz = flate2::write::GzEncoder::new(f, flate2::Compression::best());
        std::io::Write::write_all(&mut gz, all.to_text().as_bytes()).unwrap();
        gz.finish().unwrap();
        eprintln!("wrote {} ranges to {}", all.len(), out.display());
    }

    /// The raw file name of a feed body for `regenerate_snapshot`.
    fn raw_name(f: &Feed) -> String {
        format!("{}{}", f.endpoint, f.query.replace("?resource=", "-"))
    }
}

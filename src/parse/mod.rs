//! Parsers: tool output to sanitised, validated facts. This file holds the shared types and the
//! complete registry: every parser id maps to a parser in its own file (`pd`, `nmap`, `web`, `vuln`,
//! `smb`, `ldap`, `dns_text`, `net_text`, `osint`, `loot`). Parser files do not edit it.
pub mod dns_text;
pub mod ldap;
pub mod loot;
pub mod net_text;
pub mod nmap;
pub mod osint;
pub mod pd;
mod script;
pub mod smb;
pub mod vuln;
pub mod web;

use crate::fact::store::StoredFact;
use crate::fact::FactRecord;
use crate::lane::model::{Lane, Mode};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

pub struct ParseCtx<'a> {
    pub lane: &'a Lane,
    pub trigger: &'a StoredFact,
    pub bound: &'a [StoredFact],
    pub mode: Mode,
    pub run_id: i64,
    pub batch_inputs: &'a [String],
}

/// How the process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExitStatusKind {
    /// exited on its own; `Captured.exit` holds the code
    Exited,
    /// killed by a signal it did not get from us
    Signaled,
    TimedOut,
    /// stopped by us at the download limit; what it had fetched is there
    TooBig,
    Cancelled,
    /// never started (missing binary, exec error); the reason is in `stderr_tail`
    SpawnFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Captured {
    pub exit: Option<i32>,
    pub status: ExitStatusKind,
    /// full raw output, capped at 256 MiB each
    pub stdout_path: PathBuf,
    pub stderr_path: PathBuf,
    /// ≤ 1 MiB each, for classification/diagnose
    pub stdout_head: Vec<u8>,
    pub stderr_tail: Vec<u8>,
    pub artifact_path: Option<PathBuf>,
}

pub trait Parser: Send + Sync {
    /// Sanitised, validated facts. Must not panic on malformed or truncated input.
    fn parse(&self, ctx: &ParseCtx, out: &Captured) -> Vec<FactRecord>;
}

/// Every parser id, in table order, then the parsers added for the Redis and HTTP fetch lanes.
const ENTRIES: &[(&str, &dyn Parser)] = &[
    ("rustscan_grep", &pd::RustscanGrep),
    ("naabu_jsonl", &pd::NaabuJsonl),
    ("httpx_jsonl", &pd::HttpxJsonl),
    ("tlsx_jsonl", &pd::TlsxJsonl),
    ("katana_jsonl", &pd::KatanaJsonl),
    ("nuclei_jsonl", &pd::NucleiJsonl),
    ("dnsx_jsonl", &pd::DnsxJsonl),
    ("subfinder_jsonl", &pd::SubfinderJsonl),
    ("nmap_xml", &nmap::NmapXml),
    ("nerva_json", &nmap::NervaJson),
    ("testssl_json", &web::TestsslJson),
    ("gowitness_jsonl", &web::GowitnessJsonl),
    ("ferox_json", &web::FeroxJson),
    ("ffuf_json", &web::FfufJson),
    ("ffuf_vhost_json", &web::FfufVhostJson),
    ("wpscan_json", &web::WpscanJson),
    ("shortscan_json", &web::ShortscanJson),
    ("searchsploit_json", &vuln::SearchsploitJson),
    ("vulnx_json", &vuln::VulnxJson),
    ("netexec_smb", &smb::NetexecSmb),
    ("spider_plus_json", &smb::SpiderPlusJson),
    ("smbclient_list", &smb::SmbclientList),
    ("smbclient_ls", &smb::SmbclientLs),
    ("enum4linux_json", &smb::Enum4linuxJson),
    ("netexec_ldap", &ldap::NetexecLdap),
    ("ldif_rootdse", &ldap::LdifRootdse),
    ("ldif_users", &ldap::LdifUsers),
    ("dig_text", &dns_text::DigText),
    ("dig_axfr", &dns_text::DigAxfr),
    ("netexec_nfs", &net_text::NetexecNfs),
    ("rsync_list", &net_text::RsyncList),
    ("snmp_walk", &net_text::SnmpWalk),
    ("redis_info", &net_text::RedisInfo),
    ("ssh_audit_json", &net_text::SshAuditJson),
    ("generic_banner", &net_text::GenericBanner),
    ("crtsh_json", &osint::CrtshJson),
    ("rdap_json", &osint::RdapJson),
    ("cymru_whois", &osint::CymruWhois),
    ("trufflehog_json", &loot::TrufflehogJson),
    ("exiftool_json", &loot::ExiftoolJson),
    ("loot_scan", &loot::LootScan),
    // Redis and HTTP fetch parsers
    ("redis_scan", &net_text::RedisScan),
    ("redis_type", &net_text::RedisType),
    ("redis_value", &net_text::RedisValue),
    ("http_fetch", &web::HttpFetch),
    ("joomla_manifest", &web::JoomlaManifest),
];

/// All parser ids. Lanes name parsers by these ids; the loader rejects others.
pub fn registry() -> &'static HashMap<&'static str, &'static dyn Parser> {
    static REGISTRY: OnceLock<HashMap<&'static str, &'static dyn Parser>> = OnceLock::new();
    REGISTRY.get_or_init(|| ENTRIES.iter().copied().collect())
}

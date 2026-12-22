//! `beskar export --wbird`: the versioned JSON bundle wbird reads. Every field maps to a fact or a
//! view. The bundle carries no secret values (wbird reads those from `v_credentials`), and evidence
//! strings here have known secrets redacted like the report's. Nothing Kerberos-active and nothing
//! that needs creds is in it; those actions are wbird's.
use super::{ip_key, EngagementData, HuntStatus, Redactor};
use serde::Serialize;

/// The bundle's `schema` value.
pub const SCHEMA: &str = "beskar.wbird/1";

/// `beskar.wbird/1`, field for field.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Bundle {
    pub schema: &'static str,
    pub engagement: Engagement,
    /// `v_hosts`
    pub hosts: Vec<Host>,
    /// `v_services`
    pub services: Vec<Service>,
    /// `v_domains` (domain ⋈ domain_info)
    pub domains: Vec<Domain>,
    /// `v_dcs`, ports from `v_services`
    pub dcs: Vec<Dc>,
    /// `clock_skew` facts
    pub clock_skew: Vec<ClockSkew>,
    /// `v_users`
    pub users: Vec<User>,
    /// from `v_users`
    pub naming_convention: Option<NamingConvention>,
    /// `v_password_policy`
    pub password_policy: Vec<PasswordPolicy>,
    /// SMB services (`v_services`) with signing/SMBv1 from `v_misconfigs` and netexec's NTLM info
    pub smb: Vec<Smb>,
    /// `v_relay_targets`
    pub relay_targets: Vec<String>,
    /// `v_shares`
    pub shares: Vec<Share>,
    /// `v_generated_files`
    pub generated_files: Vec<GeneratedFile>,
    /// `v_auth_surfaces`
    pub auth_surfaces: Vec<AuthSurface>,
    /// `v_credentials`, every kind but `default_login`
    pub credential_artifacts: Vec<CredentialArtifact>,
    /// `v_credentials` of kind `default_login`
    pub default_cred_hits: Vec<DefaultCredHit>,
    /// `v_handoffs`
    pub handoffs: Vec<Handoff>,
    /// `v_findings` rows with at least one CVE
    pub cve_candidates: Vec<CveCandidate>,
    /// `v_approvals_pending`
    pub pending_approvals: Vec<PendingApproval>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Engagement {
    pub id: i64,
    pub label: Option<String>,
    /// RFC 3339, UTC
    pub exported: String,
    /// complete | waiting_for_approval | budget_exhausted | cancelled | unfinished
    pub status: &'static str,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Host {
    pub ip: String,
    pub scope: String,
    /// wbird may work it: in scope, authorized by the operator, or its scope approval approved
    pub authorized: bool,
    pub provider: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Service {
    pub host: String,
    pub port: u16,
    pub proto: String,
    pub canon: String,
    pub product: String,
    pub version: String,
    pub cpe: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Domain {
    pub name: String,
    /// public | internal
    pub kind: Option<String>,
    pub netbios: Option<String>,
    pub sid: Option<String>,
    pub functional_level: Option<String>,
    pub forest: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Dc {
    pub host: String,
    pub domain: String,
    pub ports: Vec<u16>,
    pub srv_evidence: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ClockSkew {
    pub host: String,
    pub skew_secs: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct User {
    pub principal: String,
    pub domain: Option<String>,
    pub sources: Vec<String>,
    pub display_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct NamingConvention {
    pub pattern: String,
    pub confidence: f32,
    pub basis: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PasswordPolicy {
    pub host: String,
    pub lockout_threshold: Option<i64>,
    pub lockout_window_min: Option<i64>,
    pub min_length: Option<i64>,
    pub complexity: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Smb {
    pub host: String,
    pub port: u16,
    /// `null` when nothing checked it
    pub signing_required: Option<bool>,
    /// `null` when nothing checked it
    pub smbv1: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Share {
    pub host: String,
    pub proto: String,
    pub name: String,
    pub access: String,
    pub via: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct GeneratedFile {
    pub kind: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AuthSurface {
    pub host: String,
    pub port: Option<u16>,
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CredentialArtifact {
    pub host: String,
    pub principal: String,
    pub kind: String,
    pub source_lane: String,
    pub evidence: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DefaultCredHit {
    pub host: String,
    pub service: Option<String>,
    pub principal: String,
    pub evidence: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Handoff {
    pub subject: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CveCandidate {
    pub host: String,
    pub port: Option<u16>,
    pub cves: Vec<String>,
    pub severity: String,
    pub kev: bool,
    pub poc: bool,
    pub nuclei_template: Option<String>,
    pub epss: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PendingApproval {
    pub id: i64,
    pub kind: String,
    pub summary: String,
}

/// The bundle for one engagement snapshot. In a reopened engagement it holds what this run saw;
/// what only an earlier run knew stays in the report.
pub fn bundle(d: &EngagementData, status: HuntStatus, exported: i64) -> Bundle {
    let d = &d.current();
    let red = Redactor::new(d);
    let mut hosts: Vec<Host> = d.hosts.iter().map(|h| Host { ip: h.host.clone(), scope: h.meta.scope.clone(), authorized: d.authorized(h), provider: h.provider.clone() }).collect();
    hosts.sort_by_key(|x| ip_key(&x.ip));

    let mut services: Vec<Service> = d
        .services
        .iter()
        .map(|s| Service { host: s.host.clone(), port: s.port, proto: s.proto.clone(), canon: s.canon.clone(), product: s.product.clone(), version: s.version.clone(), cpe: s.cpe.clone() })
        .collect();
    services.sort_by(|a, b| ip_key(&a.host).cmp(&ip_key(&b.host)).then(a.port.cmp(&b.port)).then(a.proto.cmp(&b.proto)));

    let mut domains: Vec<Domain> = d
        .domains
        .iter()
        .map(|x| Domain { name: x.name.clone(), kind: x.kind.clone(), netbios: x.netbios.clone(), sid: x.sid.clone(), functional_level: x.functional_level.clone(), forest: x.forest.clone() })
        .collect();
    domains.sort_by(|a, b| a.name.cmp(&b.name));

    let mut dcs: Vec<Dc> = d.dcs.iter().map(|x| Dc { host: x.host.clone(), domain: x.domain.clone(), ports: d.ports_of(&x.host), srv_evidence: x.srv_evidence.clone() }).collect();
    dcs.sort_by_key(|x| ip_key(&x.host));

    let mut clock_skew: Vec<ClockSkew> = d
        .facts_of(crate::fact::FactKind::ClockSkew)
        .filter_map(|f| match &f.rec.fact {
            crate::fact::Fact::ClockSkew(c) => Some(ClockSkew { host: c.ip.to_string(), skew_secs: c.skew_secs }),
            _ => None,
        })
        .collect();
    clock_skew.sort_by_key(|x| ip_key(&x.host));

    let mut users: Vec<User> =
        d.users.iter().map(|u| User { principal: u.principal.clone(), domain: u.domain.clone(), sources: u.sources.clone(), display_name: u.display_name.clone() }).collect();
    users.sort_by(|a, b| a.domain.cmp(&b.domain).then(a.principal.to_lowercase().cmp(&b.principal.to_lowercase())));

    let mut password_policy: Vec<PasswordPolicy> = d
        .policies
        .iter()
        .map(|p| PasswordPolicy { host: p.host.clone(), lockout_threshold: p.lockout_threshold, lockout_window_min: p.lockout_window_min, min_length: p.min_length, complexity: p.complexity })
        .collect();
    password_policy.sort_by_key(|x| ip_key(&x.host));

    let mut shares: Vec<Share> = d.shares.iter().map(|s| Share { host: s.host.clone(), proto: s.proto.clone(), name: s.name.clone(), access: s.access.clone(), via: s.via.clone() }).collect();
    shares.sort_by(|a, b| ip_key(&a.host).cmp(&ip_key(&b.host)).then(a.proto.cmp(&b.proto)).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));

    let mut generated_files: Vec<GeneratedFile> = d.generated_files.iter().map(|g| GeneratedFile { kind: g.kind.clone(), path: g.path.clone() }).collect();
    generated_files.sort_by(|a, b| (&a.kind, &a.path).cmp(&(&b.kind, &b.path)));

    let mut auth_surfaces: Vec<AuthSurface> = d.auth_surfaces.iter().map(|a| AuthSurface { host: a.host.clone(), port: a.port, kind: a.kind.clone(), detail: red.scrub(&a.detail) }).collect();
    auth_surfaces.sort_by(|a, b| ip_key(&a.host).cmp(&ip_key(&b.host)).then(a.port.cmp(&b.port)).then(a.kind.cmp(&b.kind)));

    let mut credential_artifacts = Vec::new();
    let mut default_cred_hits = Vec::new();
    for c in &d.creds {
        if c.kind == "default_login" {
            default_cred_hits.push(DefaultCredHit { host: c.host.clone(), service: c.service.clone(), principal: c.principal.clone(), evidence: red.scrub(&c.meta.evidence) });
        } else {
            credential_artifacts.push(CredentialArtifact {
                host: c.host.clone(),
                principal: c.principal.clone(),
                kind: c.kind.clone(),
                source_lane: c.meta.source_lane.clone(),
                evidence: red.scrub(&c.meta.evidence),
            });
        }
    }
    credential_artifacts.sort_by(|a: &CredentialArtifact, b| ip_key(&a.host).cmp(&ip_key(&b.host)).then(a.principal.cmp(&b.principal)).then(a.kind.cmp(&b.kind)));
    default_cred_hits.sort_by(|a: &DefaultCredHit, b| ip_key(&a.host).cmp(&ip_key(&b.host)).then(a.principal.cmp(&b.principal)));

    let mut handoffs: Vec<Handoff> = d.handoffs.iter().map(|h| Handoff { subject: h.subject.clone(), reason: h.reason.clone() }).collect();
    handoffs.sort_by(|a, b| (&a.subject, &a.reason).cmp(&(&b.subject, &b.reason)));

    let mut cve_candidates: Vec<CveCandidate> = d
        .vulns
        .iter()
        .filter(|v| !v.cves.is_empty())
        .map(|v| CveCandidate {
            host: v.host.clone(),
            port: v.port,
            cves: v.cves.clone(),
            severity: v.severity.clone(),
            kev: v.kev,
            poc: v.poc,
            nuclei_template: v.template.clone(),
            epss: v.epss,
        })
        .collect();
    cve_candidates.sort_by(|a, b| ip_key(&a.host).cmp(&ip_key(&b.host)).then(a.port.cmp(&b.port)).then(a.cves.cmp(&b.cves)));

    Bundle {
        schema: SCHEMA,
        engagement: Engagement { id: d.eng, label: d.label.clone(), exported: rfc3339(exported), status: status.wire() },
        hosts,
        services,
        domains,
        dcs,
        clock_skew,
        users,
        naming_convention: d.naming().map(|n| NamingConvention { pattern: n.pattern, confidence: n.confidence, basis: n.basis }),
        password_policy,
        smb: d.smb().into_iter().map(|s| Smb { host: s.host, port: s.port, signing_required: s.signing_required, smbv1: s.smbv1 }).collect(),
        relay_targets: d.relay_targets.clone(),
        shares,
        generated_files,
        auth_surfaces,
        credential_artifacts,
        default_cred_hits,
        handoffs,
        cve_candidates,
        pending_approvals: d.approvals.iter().map(|a| PendingApproval { id: a.id, kind: a.kind.clone(), summary: red.scrub(&a.summary) }).collect(),
    }
}

/// Pretty JSON with a trailing newline.
pub fn to_json(b: &Bundle) -> String {
    let mut s = serde_json::to_string_pretty(b).unwrap_or_else(|e| format!("{{\"error\":\"{}\"}}", e));
    s.push('\n');
    s
}

/// `2026-12-19T20:40:00Z`
fn rfc3339(ts: i64) -> String {
    let d = crate::ui::fmt_ts(ts); // "YYYY-MM-DD HH:MM", UTC
    format!("{}T{}:{:02}Z", &d[..10], &d[11..], ts.rem_euclid(60))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_is_utc() {
        assert_eq!(rfc3339(1_797_712_800), "2026-12-19T20:40:00Z");
        assert_eq!(rfc3339(1_797_712_859), "2026-12-19T20:40:59Z");
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
    }
}

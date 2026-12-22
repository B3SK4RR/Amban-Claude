//! The seeded hunt the snapshots use, shaped like a real run (10.129.100.177: 22 OpenSSH 9.6p1, 139/445 Samba
//! smbd 4; 8080 and the share contents are invented): 21 lanes, 11 findings, 2 approvals (#12 SCOPE
//! 10.129.100.180, #13 FIX smb-e4l) and the redacted secret `S3cr… (12)`. Everything goes through
//! `App::update`, so the snapshots test the real event path; only the loot counts are set directly.
use crate::event::{ApprovalKind, EngineEvent, ProgressUnit};
use crate::fact::model::{FactKind, ScopeStatus, Severity};
use crate::lane::model::Mode;
use crate::scope::ScopeSummary;
use crate::sched::LaneState;
use crate::tui::app::{App, TuiOpts};
use crate::tui::caps::Caps;
use crate::tui::msg::Msg;

/// The clock the snapshots are taken at: 4:12 into the hunt.
pub const NOW: u64 = 252_000;

/// (id, lane, subject)
pub const LANES: [(i64, &str, &str); 21] = [
    (1, "loot-secrets", "IT/deploy.ps1"),
    (2, "tcp-sweep-loud", "10.129.100.180"),
    (3, "smb-e4l", "IRONCLAD"),
    (4, "smb-spider", "//IRONCLAD/Public"),
    (5, "web-content-loud", "ironclad.htb:8080"),
    (6, "web-probe", "ironclad.htb:8080"),
    (7, "loot-metadata", "Public · 6 docs"),
    (8, "dns-records", "ironclad.htb"),
    (9, "searchsploit", "Samba smbd 4"),
    (10, "web-screenshot", "ironclad.htb:8080"),
    (11, "smb-anon-null", "IRONCLAD"),
    (12, "smb-list-fallback", "IRONCLAD"),
    (13, "smb-fingerprint", "10.129.100.177:139"),
    (14, "svc-version", "4 ports"),
    (15, "tcp-sweep-loud", "10.129.100.177"),
    (16, "dns-axfr", "ironclad.htb"),
    (17, "ssh-audit-loud", "10.129.100.177:22"),
    (18, "web-crawl", "ironclad.htb:8080"),
    (19, "web-nuclei", "ironclad.htb:8080"),
    (20, "vulnx", "Apache Tomcat 9.0.65"),
    (21, "udp-top", "10.129.100.177"),
];

const RING: [(&str, &str, &str); 14] = [
    ("Public/Welcome.txt", "1.2K", "03-11 09:14"),
    ("Public/IT/deploy.ps1", "3.4K", "05-02 16:40"),
    ("Public/IT/hosts.bak", "0.3K", "05-02 16:41"),
    ("Public/IT/drivers/README.md", "0.9K", "02-07 11:02"),
    ("Public/IT/drivers/install.bat", "0.4K", "02-07 11:02"),
    ("Public/HR/Onboarding_2024.docx", "48K", "01-19 08:55"),
    ("Public/HR/Benefits_FAQ.docx", "31K", "01-19 08:57"),
    ("Public/HR/Policies/Password.pdf", "212K", "11-30 13:20"),
    ("Public/HR/Policies/Remote.pdf", "96K", "11-30 13:21"),
    ("Public/Finance/Q1_summary.xlsx", "88K", "04-02 10:12"),
    ("Public/Finance/Q2_draft.xlsx", "91K", "06-28 15:03"),
    ("Public/Marketing/logo_v3.png", "1.1M", "03-03 12:00"),
    ("Public/Marketing/brief.txt", "2.0K", "03-03 12:04"),
    ("Public/backup/web.config.old", "4.1K", "04-21 18:22"),
];

fn at(app: &mut App, t: u64, ev: EngineEvent) {
    app.now = t;
    app.update(Msg::Engine(ev));
}

fn state(app: &mut App, t: u64, id: i64, s: LaneState, reason: &str, secs: f64) {
    at(app, t, EngineEvent::LaneState { id, state: s, reason: reason.into(), secs });
}

fn fact(app: &mut App, t: u64, id: i64, kind: FactKind, summary: &str, subject: &str, scope: ScopeStatus) {
    at(app, t, EngineEvent::FactDiscovered { fact_id: id, kind, summary: summary.into(), subject: subject.into(), scope, lane_run: None });
}

fn finding(app: &mut App, t: u64, id: i64, sev: Severity, lane: &str, on: &str, text: &str) {
    at(app, t, EngineEvent::Finding { id, severity: sev, lines: vec![format!("{} on {}", lane, on), text.to_string()] });
}

/// The seeded IRONCLAD hunt at `NOW`, `size` cells, with these capabilities.
pub fn ironclad(caps: Caps, calm: bool, size: (u16, u16)) -> App {
    let mut opts = TuiOpts::new(caps);
    opts.calm = calm;
    opts.no_splash = true;
    let mut app = App::new(opts);
    app.update(Msg::Resize(size.0, size.1));
    let ip = "ip:10.129.100.177";
    at(&mut app, 0, EngineEvent::HuntStarted { target: "10.129.100.177".into(), engagement: 7, profile: Mode::Loud, scope: ScopeSummary { entries: vec!["10.129.100.177/32".into()], exclude: vec![], never: vec![] } });
    fact(&mut app, 0, 100, FactKind::Host, "host 10.129.100.177", ip, ScopeStatus::InScope);
    // queue every lane in run order
    let order = [15i64, 21, 14, 17, 13, 11, 12, 16, 3, 10, 5, 4, 6, 7, 1, 9, 8, 2, 18, 19, 20];
    for (k, id) in order.iter().enumerate() {
        let (_, lane, subject) = LANES[(*id - 1) as usize];
        at(&mut app, 1000 + k as u64 * 500, EngineEvent::LaneQueued { id: *id, lane: lane.into(), subject: subject.into() });
    }
    // the sweep and the services
    state(&mut app, 2_000, 15, LaneState::Running, "", 0.0);
    state(&mut app, 2_000, 21, LaneState::Running, "", 0.0);
    for (fid, port) in [(101, 22), (102, 139), (103, 445), (104, 8080)] {
        fact(&mut app, 60_000, fid, FactKind::Port, &format!("10.129.100.177:{}/tcp open", port), ip, ScopeStatus::InScope);
    }
    state(&mut app, 64_000, 15, LaneState::Done, "info", 62.0);
    state(&mut app, 64_500, 14, LaneState::Running, "", 0.0);
    state(&mut app, 64_500, 17, LaneState::Running, "", 0.0);
    state(&mut app, 73_500, 17, LaneState::Done, "negative", 9.0);
    for (fid, s) in [(105, "10.129.100.177:22/tcp ssh OpenSSH 9.6p1"), (106, "10.129.100.177:139/tcp netbios-ssn Samba smbd 4"), (107, "10.129.100.177:445/tcp microsoft-ds Samba smbd 4"), (108, "10.129.100.177:8080/tcp http Apache Tomcat 9.0.65")] {
        fact(&mut app, 110_000, fid, FactKind::Service, s, ip, ScopeStatus::InScope);
    }
    fact(&mut app, 111_000, 109, FactKind::NtlmInfo, "NTLM ironclad.htb ironclad.htb on 10.129.100.177", ip, ScopeStatus::InScope);
    state(&mut app, 112_500, 14, LaneState::Done, "info", 48.0);
    // smb
    for id in [13, 11, 12, 16] {
        state(&mut app, 113_000, id, LaneState::Running, "", 0.0);
    }
    state(&mut app, 117_000, 13, LaneState::Done, "finding", 4.0);
    state(&mut app, 119_000, 11, LaneState::Done, "finding", 6.0);
    state(&mut app, 115_000, 12, LaneState::Done, "info", 2.0);
    state(&mut app, 114_000, 16, LaneState::Done, "negative: tcp/53 closed", 1.0);
    for (fid, s) in [(110, "share \\\\10.129.100.177\\public (read)"), (111, "share \\\\10.129.100.177\\ipc$ (read)"), (112, "share \\\\10.129.100.177\\development (none)")] {
        fact(&mut app, 119_000, fid, FactKind::Share, s, ip, ScopeStatus::InScope);
    }
    state(&mut app, 120_000, 3, LaneState::Running, "", 0.0);
    state(&mut app, 122_000, 21, LaneState::Cancelled, "by operator", 30.0);
    // web
    state(&mut app, 101_000, 5, LaneState::Running, "", 0.0);
    state(&mut app, 124_000, 10, LaneState::Running, "", 0.0);
    state(&mut app, 128_000, 10, LaneState::Failed, "chromium exit 1: no display", 4.0);
    // the fix approval and the scope approval
    at(&mut app, 127_000, EngineEvent::ApprovalNeeded { id: 12, kind: ApprovalKind::ScopeUnlinked, summary: "10.129.100.180 · intranet.ironclad.htb".into(), evidence: "named in Public/IT/hosts.bak · no org link".into(), argv: None });
    state(&mut app, 127_000, 2, LaneState::WaitingApproval, "approval #12: scope_unlinked", 0.0);
    fact(&mut app, 127_000, 113, FactKind::Host, "host 10.129.100.180", "ip:10.129.100.180", ScopeStatus::PendingApproval);
    at(&mut app, 128_000, EngineEvent::ApprovalNeeded {
        id: 13,
        kind: ApprovalKind::Fix,
        summary: "smb-e4l · enum4linux-ng exit 1".into(),
        evidence: "No module named 'ldap3' · not in catalog".into(),
        argv: Some(vec!["pipx".into(), "inject".into(), "enum4linux-ng".into(), "ldap3".into()]),
    });
    state(&mut app, 128_000, 3, LaneState::WaitingApproval, "approval #13: fix", 0.0);
    // the spider, the lookups and the rest
    state(&mut app, 145_000, 4, LaneState::Running, "", 0.0);
    state(&mut app, 240_000, 7, LaneState::Running, "", 0.0);
    state(&mut app, 247_000, 6, LaneState::Running, "", 0.0);
    state(&mut app, 249_000, 9, LaneState::Running, "", 0.0);
    state(&mut app, 250_000, 8, LaneState::Running, "", 0.0);
    // the bounty
    state(&mut app, 246_000, 1, LaneState::Running, "", 0.0);
    fact(&mut app, 247_000, 114, FactKind::Cred, "Password for svc_backup on 10.129.100.177", ip, ScopeStatus::InScope);
    state(&mut app, 247_000, 1, LaneState::ReadyForWbird, "finding", 1.0);
    // findings in arrival order (the view shows newest first)
    let findings: [(u64, i64, Severity, &str, &str, &str); 11] = [
        (6_000, 11, Severity::Info, "smb-anon-null", "//IRONCLAD/IPC$", "IPC$ READ via null session"),
        (8_000, 6, Severity::Info, "web-probe", "http://ironclad.htb:8080", "title Apache Tomcat/9.0.65 · server Apache-Coyote/1.1"),
        (12_000, 15, Severity::Info, "tcp-sweep-loud", "10.129.100.177", "4 open tcp ports: 22, 139, 445, 8080"),
        (14_000, 14, Severity::Info, "svc-version", "10.129.100.177", "22 OpenSSH 9.6p1 · 139/445 Samba 4 · 8080 Tomcat 9.0.65"),
        (24_000, 12, Severity::Info, "smb-list-fallback", "IRONCLAD", "shares Public, Development, IPC$, print$"),
        (62_000, 13, Severity::Low, "smb-fingerprint", "10.129.100.177:445", "SMBv1 disabled · SMB 3.1.1 dialect"),
        (92_000, 13, Severity::Medium, "smb-fingerprint", "10.129.100.177:139", "SMB signing not required · relay target"),
        (127_000, 6, Severity::Medium, "web-probe", "http://ironclad.htb:8080", "Apache Tomcat 9.0.65 · /manager/html answers 401"),
        (140_000, 11, Severity::High, "smb-anon-null", "//IRONCLAD/Public", "READ via null session · 23 files"),
        (211_000, 7, Severity::Low, "loot-metadata", "Public/HR/*.docx", "authors j.morrison, a.chen · naming first.last"),
        (248_000, 1, Severity::Critical, "loot-secrets", "//IRONCLAD/Public/IT/deploy.ps1", "credential svc_backup : S3cr… (12) → hand to wbird"),
    ];
    for (t, id, sev, lane, on, text) in findings {
        finding(&mut app, t, id, sev, lane, on, text);
    }
    // progress for the running lanes
    for k in 0..15u64 {
        let done = [0u64, 1, 1, 2, 3, 3, 5, 6, 6, 8, 9, 10, 12, 13, 14][k as usize];
        at(&mut app, 146_000 + k * 7_000, EngineEvent::Progress { id: 4, done, total: Some(23), unit: ProgressUnit::Files });
    }
    at(&mut app, 250_000, EngineEvent::Progress { id: 5, done: 1_200, total: Some(30_000), unit: ProgressUnit::Requests });
    let argv = "nxc smb 10.129.100.177 -u '' -p '' -M spider_plus -o DOWNLOAD_FLAG=True";
    at(&mut app, 250_500, EngineEvent::LaneArgv { id: 4, argv: argv.split_whitespace().map(str::to_string).collect() });
    app.now = NOW;
    for (path, size, date) in RING {
        app.push_line(4, &format!("{}  {}  {}", path, size, date));
    }
    if let Some(l) = app.lane_mut(4) {
        l.looted = Some(9);
        l.secrets = Some(1);
        l.last_line = Some(NOW - 1_000);
    }
    at(&mut app, 251_000, EngineEvent::ReadyForWbird { subject: "loot-secrets".into(), reason: "credential svc_backup".into() });
    app.now = NOW;
    app.ui.sel_lane = Some(4);
    app.ui.sel_approval = Some(12);
    app.toasts.clear();
    // the snapshots freeze the widgets: effects spawned while seeding (lane transitions, reveals)
    // only decorate, so the fixture starts from a quiet effect manager
    app.fx = crate::tui::anim::fx::Fx::for_terminal(app.calm(), &app.theme(), app.caps);
    app.tick();
    app
}

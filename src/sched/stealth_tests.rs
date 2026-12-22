//! Stealth pacing and negative diagnoses, end to end through the supervisor with the fake runner of
//! `sched::tests`.
use super::tests::*;
use super::*;
use crate::fact::model::*;

/// A sweep, service ID and a content lane, all triggered per host or port.
const PACED: &str = r#"
[[lane]]
id = "tcp-sweep"
why = "open ports"
tags = ["discovery", "ports"]
when = { fact = "host" }
modes = ["loud", "stealth"]
class = "nmap"
tool = "naabu"
cmd = ["naabu", "-host", "{host}", "-j"]
parser = "naabu_jsonl"
emits = ["port"]

[[lane]]
id = "svc-id"
why = "what speaks on the port"
tags = ["discovery"]
when = { fact = "port" }
modes = ["loud", "stealth"]
tool = "nerva"
cmd = ["nerva", "-t", "{host_url}:{port}", "--json"]
parser = "nerva_json"
emits = ["service"]

[[lane]]
id = "content"
why = "quick hits"
tags = ["web", "content"]
when = { fact = "port" }
modes = ["loud", "stealth"]
class = "scanner"
tool = "ffuf"
cmd = ["ffuf", "-u", "http://{host_url}:{port}/FUZZ", "-w", "{wl:quickhits}", "-of", "json", "-o", "{out}"]
timeout = 3600
artifact = "file:{out}"
parser = "ffuf_json"
emits = ["url"]
"#;

fn paced_script(ports: &'static [u16], sweep_ms: u64, id_ms: u64) -> Script {
    Arc::new(move |bin, argv| match bin {
        "naabu" => Canned { delay: Duration::from_millis(sweep_ms), ..naabu(argv, ports) },
        "nerva" => Canned { delay: Duration::from_millis(id_ms), ..nerva(argv) },
        "ffuf" => Canned { out: "{\"results\":[]}\n".into(), delay: Duration::from_millis(20), ..Canned::default() },
        _ => Canned::default(),
    })
}

/// The host a fake call talks to.
fn host_of(c: &Call) -> String {
    if let Some(h) = arg_after(&c.argv, "-host") {
        return h;
    }
    if let Some(t) = arg_after(&c.argv, "-t") {
        return t.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or(t);
    }
    if let Some(u) = arg_after(&c.argv, "-u") {
        return u.trim_start_matches("http://").split(':').next().unwrap_or_default().to_string();
    }
    String::new()
}

fn overlaps(a: &Call, b: &Call) -> bool {
    let (ae, be) = (a.end.unwrap_or(a.start), b.end.unwrap_or(b.start));
    a.start < be && b.start < ae
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stealth_runs_lanes_in_parallel_on_different_hosts_never_two_on_one() {
    let mut s = Setup::new(PACED, paced_script(&[22], 300, 60));
    s.mode = Mode::Stealth;
    s.scope = net24();
    let hosts = ["10.129.100.177", "10.129.100.178", "10.129.100.179", "10.129.100.180"];
    let (sup, t) = build(s, |o| o.seeds = hosts.iter().map(|h| rec(host(h), 0)).collect()).await;
    let done = run(sup).await;
    assert_eq!(done.status, DoneStatus::Complete);
    let calls = t.runner.calls.lock().clone();
    assert_eq!(calls.iter().filter(|c| c.bin == "naabu").count(), 4);
    // never two lanes on one host at once
    for (i, a) in calls.iter().enumerate() {
        for b in &calls[i + 1..] {
            if host_of(a) == host_of(b) {
                assert!(!overlaps(a, b), "{} and {} overlap on {}", a.bin, b.bin, host_of(a));
            }
        }
    }
    // but several hosts at once, never more than the stealth limit
    // the most calls in flight at any one start
    let peak = calls.iter().map(|a| calls.iter().filter(|b| b.start <= a.start && b.end.unwrap_or(b.start) > a.start).count()).max().unwrap_or(0);
    assert!(peak >= 2, "stealth ran one lane at a time: {:?}", calls.iter().map(|c| (&c.bin, host_of(c))).collect::<Vec<_>>());
    assert!(peak <= profile::STEALTH_GLOBAL, "peak {}", peak);
    // the sweeps are long lanes: they leave one slot to the short ones
    let sweeps: Vec<&Call> = calls.iter().filter(|c| c.bin == "naabu").collect();
    let sweep_peak = sweeps.iter().map(|a| sweeps.iter().filter(|b| b.start <= a.start && b.end.unwrap_or(b.start) > a.start).count()).max().unwrap_or(0);
    assert_eq!(sweep_peak, profile::STEALTH_GLOBAL - 1, "sweeps in flight at once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stealth_content_goes_last_with_the_quick_list_and_the_time_box() {
    let mut s = Setup::new(PACED, paced_script(&[22, 80, 443], 30, 40));
    s.mode = Mode::Stealth;
    let (sup, t) = build(s, |o| o.seeds = vec![rec(host(BOX), 0)]).await;
    let done = run(sup).await;
    assert_eq!(done.status, DoneStatus::Complete);
    let ids = t.runner.of("nerva");
    let content = t.runner.of("ffuf");
    assert_eq!((ids.len(), content.len()), (3, 3));
    // every service ID on the host ended before the first content lane started
    let last_id = ids.iter().filter_map(|c| c.end).max().unwrap();
    let first_content = content.iter().map(|c| c.start).min().unwrap();
    assert!(first_content >= last_id, "content started before service ID was done");
    for c in &content {
        assert_eq!(c.timeout, stealth::CONTENT_MAX, "the stealth content time box");
        let wl = arg_after(&c.argv, "-w").unwrap();
        assert!(wl.ends_with(stealth::QUICK_FILE), "{}", wl);
        assert_eq!(std::fs::read_to_string(&wl).unwrap(), stealth::quick_list_body(), "the quick list is written into the lane dir");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loud_content_keeps_its_list_and_its_timeout() {
    let (sup, t) = build(Setup::new(PACED, paced_script(&[80], 10, 10)), |o| o.seeds = vec![rec(host(BOX), 0)]).await;
    let done = run(sup).await;
    assert_eq!(done.status, DoneStatus::Complete);
    let content = t.runner.of("ffuf");
    assert_eq!(content.len(), 1);
    assert_eq!(arg_after(&content[0].argv, "-w").as_deref(), Some("/wl/quickhits.txt"));
    assert_eq!(content[0].timeout, Duration::from_secs(3600));
}

const ROOTS: &str = r#"
[[lane]]
id = "content-root"
why = "quick hits on a web root"
tags = ["web", "content"]
when = { fact = "web_root", attrs = [ { attr = "hostname", absent = true }, { attr = "redirect_target", absent = true } ] }
modes = ["loud", "stealth"]
target = "web_root"
class = "scanner"
tool = "ffuf"
cmd = ["ffuf", "-u", "{base_url}/FUZZ", "-w", "{wl:quickhits}", "-of", "json", "-o", "{out}"]
timeout = 3600
artifact = "file:{out}"
parser = "ffuf_json"
emits = ["url"]
"#;

fn root(base: &str, port: u16) -> Fact {
    Fact::WebRoot(WebRoot { base_url: base.into(), ip: ip(BOX), port, hostname: None, status: Some(200), title: None, redirect_target: None, reach: Reach::Direct })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stealth_runs_one_content_pass_per_site() {
    let script: Script = Arc::new(|bin, _| match bin {
        "ffuf" => Canned { out: "{\"results\":[]}\n".into(), delay: Duration::from_millis(50), ..Canned::default() },
        _ => Canned::default(),
    });
    let mut s = Setup::new(ROOTS, script);
    s.mode = Mode::Stealth;
    let seeds = vec![
        rec(host(BOX), 0),
        rec(root(&format!("http://{}:80", BOX), 80), 0),
        rec(root(&format!("https://{}:443", BOX), 443), 0),
        rec(root(&format!("http://{}:8080", BOX), 8080), 0),
    ];
    let (sup, t) = build(s, |o| o.seeds = seeds).await;
    let done = run(sup).await;
    assert_eq!(done.status, DoneStatus::Complete);
    let calls = t.runner.of("ffuf");
    assert_eq!(calls.len(), 2, "80 and 443 are one site, 8080 another: {:?}", calls.iter().map(|c| c.argv.clone()).collect::<Vec<_>>());
    assert!(calls.iter().any(|c| c.argv.iter().any(|a| a.contains(":8080/"))));
    let rows = runs(&t).await;
    let skipped: Vec<_> = rows.iter().filter(|r| r.lane_id == "content-root" && r.state == LaneState::Skipped).collect();
    assert_eq!(skipped.len(), 1, "{:?}", rows);
    assert!(skipped[0].reason.starts_with("stealth_one_pass"), "{}", skipped[0].reason);
}

const VULNX: &str = r#"
[[lane]]
id = "vulnx"
why = "cve lookup"
when = { fact = "service", attrs = [ { attr = "product", exists = true } ] }
modes = ["loud", "stealth"]
target = "none"
class = "osint"
tool = "vulnx"
cmd = ["vulnx", "search", "{query_terms}", "--json"]
parser = "vulnx_json"
emits = ["vuln"]
"#;

/// vulnx's "No results" (exit 1) ends the lane `done` as a negative result: `empty` in the tally,
/// never `failed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_negative_lookup_ends_empty_not_failed() {
    let stderr = String::from_utf8_lossy(include_bytes!("../../tests/fixtures/diagnose/vulnx-no-results.stderr")).into_owned();
    let disc = discovery_script(Duration::ZERO);
    let script: Script = Arc::new(move |bin, argv| match bin {
        "vulnx" => Canned { err: stderr.clone(), exit: 1, ..Canned::default() },
        other => disc(other, argv),
    });
    let lanes = format!("{}{}", DISCOVERY, VULNX);
    let (sup, t) = build(Setup::new(&lanes, script), |o| o.seeds = vec![rec(host(BOX), 0)]).await;
    let done = run(sup).await;
    assert_eq!(done.status, DoneStatus::Complete);
    assert!(!t.runner.of("vulnx").is_empty());
    let rows = runs(&t).await;
    let vx: Vec<_> = rows.iter().filter(|r| r.lane_id == "vulnx").collect();
    assert!(!vx.is_empty());
    for r in &vx {
        assert_eq!(r.state, LaneState::Done, "{:?}", r);
        assert!(r.reason.starts_with("negative") && r.reason.contains("negative lookup"), "{}", r.reason);
        assert_eq!(lane_task::class_of_reason(&r.reason), Some(Classification::Negative));
    }
    assert_eq!(done.tally.failed, 0, "{:?}", done.tally);
    assert!(done.tally.negatives >= vx.len() as u32, "{:?}", done.tally);
}

/// nerva's LDAP fingerprint binds as a random DN. The stealth logon guard (`sched::logon`) leaves it off LDAP ports; loud keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stealth_leaves_the_ldap_bind_probe_out() {
    for mode in [Mode::Stealth, Mode::Loud] {
        let mut s = Setup::new(PACED, paced_script(&[22, 389], 10, 10));
        s.mode = mode;
        let (sup, t) = build(s, |o| o.seeds = vec![rec(host(BOX), 0)]).await;
        let done = run(sup).await;
        assert_eq!(done.status, DoneStatus::Complete);
        let probed: Vec<String> = t.runner.of("nerva").iter().filter_map(|c| arg_after(&c.argv, "-t")).collect();
        let rows = runs(&t).await;
        let skipped: Vec<_> = rows.iter().filter(|r| r.lane_id == "svc-id" && r.state == LaneState::Skipped).collect();
        if mode == Mode::Stealth {
            assert_eq!(probed, vec![format!("{}:22", BOX)], "{:?}", probed);
            assert_eq!(skipped.len(), 1, "{:?}", rows);
            assert!(skipped[0].reason.starts_with("stealth_no_logon: nerva fingerprints LDAP"), "{}", skipped[0].reason);
        } else {
            assert_eq!(probed.len(), 2, "{:?}", probed);
            assert!(skipped.is_empty(), "{:?}", skipped);
        }
    }
}

// --- loud is unchanged ----------------------------------

fn inst(id: i64, lane: &str) -> ReadyInstance {
    ReadyInstance { lane_run_id: id, lane_id: lane.into(), trigger_fact_id: 1, bound_fact_ids: vec![], mode: Mode::Loud, attempts: 0 }
}

/// Loud: no pacing, and the ready queue stays first come, first served (lessons aside): a content
/// lane queued before a sweep stays before it. Stealth puts the sweep first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loud_keeps_fifo_order_and_no_pacing() {
    for mode in [Mode::Loud, Mode::Stealth] {
        let mut s = Setup::new(PACED, paced_script(&[22], 10, 10));
        s.mode = mode;
        let (mut sup, _t) = build(s, |_| {}).await;
        assert_eq!(sup.admission.pacing().is_some(), mode == Mode::Stealth, "pacing only in stealth");
        sup.enqueue(inst(1, "content"));
        sup.enqueue(inst(2, "svc-id"));
        sup.enqueue(inst(3, "tcp-sweep"));
        sup.enqueue(inst(4, "content"));
        let order: Vec<i64> = sup.ready.iter().map(|r| r.lane_run_id).collect();
        if mode == Mode::Loud {
            assert_eq!(order, [1, 2, 3, 4], "loud: FIFO");
        } else {
            assert_eq!(order, [2, 3, 1, 4], "stealth: map tier first, FIFO within a tier");
        }
    }
}

/// Loud with one global slot starts the sweeps in the order the seeds came (no shuffle, no
/// waiting), and with its normal permits runs several lanes on one host at once (per host 3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loud_admits_in_queue_order_without_jitter_and_several_per_host() {
    let hosts = ["10.129.100.177", "10.129.100.178", "10.129.100.179", "10.129.100.180", "10.129.100.181"];
    let mut s = Setup::new(PACED, paced_script(&[22], 30, 10));
    s.scope = net24();
    s.permits = Some(profile::Permits { global: 1, per_host: 3, nmap_per_host: 1, scanner: 2, probe: 8, fetch: 2, osint: 2 });
    let (sup, t) = build(s, |o| {
        o.seeds = hosts.iter().map(|h| rec(host(h), 0)).collect();
        // stealth-sized timers that loud must ignore
        o.stealth_jitter = (Duration::from_secs(5), Duration::from_secs(5));
        o.stealth_gap = (Duration::from_secs(5), Duration::from_secs(5));
    })
    .await;
    let t0 = Instant::now();
    let done = run(sup).await;
    assert_eq!(done.status, DoneStatus::Complete);
    assert!(t0.elapsed() < Duration::from_secs(5), "no stealth timer in loud: {:?}", t0.elapsed());
    let sweeps: Vec<String> = t.runner.of("naabu").iter().map(host_of).collect();
    assert_eq!(sweeps, hosts, "loud admits in queue order");

    let (sup, t) = build(Setup::new(PACED, paced_script(&[22, 80, 443], 10, 300)), |o| o.seeds = vec![rec(host(BOX), 0)]).await;
    assert_eq!(run(sup).await.status, DoneStatus::Complete);
    let ids = t.runner.of("nerva");
    let peak = ids.iter().map(|a| ids.iter().filter(|b| b.start <= a.start && b.end.unwrap_or(b.start) > a.start).count()).max().unwrap_or(0);
    assert!(peak >= 2, "loud runs several lanes on one host at once (per host 3): peak {}", peak);
}

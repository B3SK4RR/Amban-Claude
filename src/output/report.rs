//! `report.md`: the sections of the dossier, with every target-derived string escaped or put in a
//! sized code span. No raw HTML, ever. Secrets show at most 4 characters and their length, and
//! "Everything we tried" keeps the negatives on purpose.
use super::{fact_label, ip_key, reason_words, redact, scope_words, EngagementData, HuntStatus, LaneRunItem, Redactor, RunItem};
use crate::event::DoneStatus;
use crate::fact::model::{Fact, FactKind, Severity};
use crate::net::endpoints::{self, Purpose};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::str::FromStr;

/// Escape `` \ ` * _ [ ] < > | # `` (and `&` `~`, so no entity or strikethrough sneaks in) and turn
/// newlines into spaces. Control characters and format characters that reorder or hide text (bidi
/// overrides, zero-width) are dropped, so nothing reaches a terminal either.
pub fn md_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\n' | '\r' | '\t' => out.push(' '),
            c if hidden(c) => {}
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '#' | '&' | '~' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// An inline code span whose backtick fence is longer than any backtick run in `s`. Newlines become
/// spaces and hidden characters are dropped, as in [`md_escape`]. Empty input gives `(empty)`,
/// since an empty code span is not one.
pub fn code_span(s: &str) -> String {
    let clean: String = s
        .chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\t' => Some(' '),
            c if hidden(c) => None,
            c => Some(c),
        })
        .collect();
    if clean.is_empty() {
        return "(empty)".into();
    }
    let mut longest = 0;
    let mut run = 0;
    for c in clean.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    // CommonMark strips one space on each side when both are there; pad so nothing is lost
    let pad = clean.starts_with('`') || clean.ends_with('`') || (clean.starts_with(' ') && clean.ends_with(' ') && !clean.trim().is_empty());
    if pad {
        format!("{} {} {}", fence, clean, fence)
    } else {
        format!("{}{}{}", fence, clean, fence)
    }
}

/// [`code_span`] for a table cell: GFM splits cells on `|` even inside code spans, so pipes are
/// escaped (the table parser removes the backslash again).
pub fn code_cell(s: &str) -> String {
    code_span(s).replace('|', "\\|")
}

/// Characters that must never reach a renderer or a terminal: controls, and the format characters
/// that reorder or hide text (bidi overrides and isolates, zero-width, BOM).
fn hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

/// The whole dossier.
pub fn render(d: &EngagementData, status: HuntStatus, generated_at: i64) -> String {
    let cx = Ctx::new(d);
    let mut out = String::new();
    cx.header(&mut out, generated_at);
    cx.status(&mut out, status);
    cx.approvals(&mut out);
    cx.summary(&mut out);
    cx.scope(&mut out);
    cx.hosts(&mut out);
    cx.findings(&mut out);
    cx.vulns(&mut out);
    cx.shares(&mut out);
    cx.access(&mut out);
    cx.ad(&mut out);
    cx.notes(&mut out);
    cx.tried(&mut out);
    let _ = writeln!(
        out,
        "---\n\n_Read from engagement #{}'s fact store through its `v_*` views. Target-controlled text is escaped; secrets show at most 4 characters and their length._",
        d.eng
    );
    out
}

struct Ctx<'a> {
    d: &'a EngagementData,
    red: Redactor,
    runs: HashMap<i64, &'a RunItem>,
    lane_runs: HashMap<i64, &'a LaneRunItem>,
    /// fact id → pending approval ids
    pending_by_fact: HashMap<i64, Vec<i64>>,
}

/// One entry of "Findings": a run (or, without one, a lane) and the high-value facts it produced.
struct Entry<'a> {
    sev: Severity,
    host: String,
    port: Option<u16>,
    lane: String,
    run: Option<&'a RunItem>,
    lines: Vec<String>,
    users: Vec<String>,
    evidence: String,
    /// when it was last seen, if only a run before the reopening saw it
    old: Option<i64>,
}

/// `2026-04-20` of a timestamp.
fn day(ts: i64) -> String {
    crate::ui::fmt_ts(ts).chars().take(10).collect()
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Run(i64),
    Lane(String, String),
}

impl<'a> Ctx<'a> {
    fn new(d: &'a EngagementData) -> Ctx<'a> {
        let mut pending_by_fact: HashMap<i64, Vec<i64>> = HashMap::new();
        for a in &d.approvals {
            if let Some(f) = a.fact_id {
                pending_by_fact.entry(f).or_default().push(a.id);
            }
        }
        Ctx {
            d,
            red: Redactor::new(d),
            runs: d.runs().map(|r| (r.id, r)).collect(),
            lane_runs: d.lane_runs.iter().map(|l| (l.id, l)).collect(),
            pending_by_fact,
        }
    }

    /// Escaped free text, secrets scrubbed.
    fn t(&self, s: &str) -> String {
        md_escape(&self.red.scrub(s))
    }

    /// [`Ctx::t`], clipped to `n` characters.
    fn tc(&self, s: &str, n: usize) -> String {
        md_escape(&clip(&self.red.scrub(s), n))
    }

    fn code(&self, s: &str) -> String {
        code_span(&self.red.scrub(s))
    }

    fn cell(&self, s: &str) -> String {
        code_cell(&self.red.scrub(s))
    }

    /// The label of a fact, or `fact #id` when it is gone.
    fn label(&self, id: i64) -> String {
        self.d.fact(id).map(|f| fact_label(&f.rec.fact)).unwrap_or_else(|| format!("fact #{}", id))
    }

    fn header(&self, out: &mut String, at: i64) {
        let target = self.d.seed().unwrap_or_else(|| "no target yet".into());
        let label = match &self.d.label {
            Some(l) => format!("engagement #{} \"{}\"", self.d.eng, self.t(l)),
            None => format!("engagement #{}", self.d.eng),
        };
        let modes = self.d.modes();
        let mode = if modes.is_empty() { "no lanes run".to_string() } else { modes.join("+") };
        let _ = writeln!(out, "# amban2 dossier: {} — {}, {}, {} UTC\n", self.t(&target), label, mode, crate::ui::fmt_ts(at));
    }

    fn status(&self, out: &mut String, status: HuntStatus) {
        let eng = self.d.eng;
        out.push_str("## Status\n\n");
        let resume = format!("`beskar --resume {}`", eng);
        let (head, how) = match status {
            HuntStatus::Done(DoneStatus::Complete) => ("**COMPLETE**: the hunt reached its fixpoint. No work is left and no approval is pending.".to_string(), "Nothing left to run.".to_string()),
            HuntStatus::Done(DoneStatus::WaitingForApproval { pending }) => (
                format!("**WAITING FOR APPROVAL ({})**: everything amban2 could do on its own is done; {} waiting for you.", pending, plural(pending as usize, "approval is", "approvals are")),
                format!(
                    "Answer each one under \"Pending approvals\" (the TUI's approval list, or `a <id>` / `d <id>` in plain mode), then continue with {}. Nothing was declined for you.",
                    resume
                ),
            ),
            HuntStatus::Done(DoneStatus::BudgetExhausted) => (
                "**BUDGET EXHAUSTED**: a budget (wall clock, depth or a cap) stopped the hunt before its fixpoint.".to_string(),
                format!("Continue with {} (raise `--max-time`, or approve the cap approvals).", resume),
            ),
            HuntStatus::Done(DoneStatus::Cancelled) => ("**CANCELLED**: the hunt was stopped before its fixpoint.".to_string(), format!("Continue with {}; re-runnable lane runs run again.", resume)),
            HuntStatus::Unfinished { open } => (
                format!("**UNFINISHED**: {} not reached an end state. The hunt is still running, or it stopped early.", plural(open as usize, "lane run has", "lane runs have")),
                format!("If no hunt is running, continue with {}.", resume),
            ),
        };
        let _ = writeln!(out, "{}\n", head);
        let _ = writeln!(out, "- How to continue: {}", how);
        if let Some(r) = &self.d.recall {
            let _ = writeln!(
                out,
                "- Reopened: {} UTC ({}). Last seen before that: {} UTC. What is marked \"earlier run\" was not seen again since; no scope or approval from before counts.",
                crate::ui::fmt_ts(r.at),
                self.t(&r.why),
                crate::ui::fmt_ts(r.before)
            );
        }
        for p in &self.d.possible {
            let _ = writeln!(out, "- New engagement, {}. To hunt in that one: `--engagement <id>`.", self.t(p));
        }
        if self.d.handoffs.is_empty() && !self.d.old_handoffs.is_empty() {
            let _ = writeln!(out, "- Ready for wbird: nothing from this run ({} from an earlier run, not seen again).", self.d.old_handoffs.len());
        } else if self.d.handoffs.is_empty() {
            out.push_str("- Ready for wbird: nothing yet (no secret or shell evidence was found).\n");
        } else {
            let subjects: Vec<String> = self.d.handoffs.iter().map(|h| format!("{} ({})", self.t(&h.subject), self.t(&h.reason.replace('_', " ")))).collect();
            let _ = writeln!(
                out,
                "- Ready for wbird: {}: {}. Hand over with `beskar export --wbird --engagement {} -o wbird.json`.",
                plural(self.d.handoffs.len(), "subject", "subjects"),
                subjects.join(", "),
                eng
            );
        }
        out.push('\n');
    }

    fn approvals(&self, out: &mut String) {
        if self.d.approvals.is_empty() {
            return;
        }
        out.push_str("## Pending approvals\n\nEach needs one key press; nothing here runs until you approve it.\n\n");
        for a in &self.d.approvals {
            let _ = writeln!(out, "### #{} · {} · {}\n", a.id, self.t(&a.kind), self.tc(&a.summary, 160));
            if let Some(f) = a.fact_id.and_then(|id| self.d.fact(id)) {
                let reason = if f.scope_reason.is_empty() { String::new() } else { format!(", {}", self.t(&reason_words(&f.scope_reason))) };
                let _ = writeln!(out, "- subject: {} {} ({}{})", <&'static str>::from(f.rec.fact.kind()), self.code(&fact_label(&f.rec.fact)), scope_words(super::scope_str(f.rec.scope)), reason);
            }
            if let Some(l) = a.lane_run_id.and_then(|id| self.lane_runs.get(&id)) {
                let _ = writeln!(out, "- lane: {} (lane run #{}) on {}", self.code(&l.lane_id), l.id, self.code(&self.label(l.trigger_fact_id)));
            }
            if let Some(b) = &a.batch_key {
                let _ = writeln!(out, "- batch: {}", self.code(b));
            }
            if !a.evidence.is_empty() {
                let _ = writeln!(out, "- evidence: {}", self.t(&a.evidence));
            }
            if let Some(argv) = a.argv.as_ref().filter(|v| !v.is_empty()) {
                let _ = writeln!(out, "- command: {}", self.code(&shell_join(argv)));
            }
            let bulk = if a.kind == "risk_noisy" { " · `N` approves every pending noisy lane" } else { "" };
            let _ = writeln!(out, "- answer: `a {}` approves · `d {}` declines{}\n", a.id, a.id, bulk);
        }
    }

    fn summary(&self, out: &mut String) {
        out.push_str("## Summary\n\n");
        let mut c: BTreeMap<&str, usize> = BTreeMap::new();
        for r in self.d.runs() {
            let class = match r.status.as_str() {
                "running" => continue,
                "finding" => "findings",
                "info" => "intel",
                "negative" => "empty",
                _ => "failed",
            };
            *c.entry("ran").or_default() += 1;
            *c.entry(class).or_default() += 1;
        }
        for l in &self.d.lane_runs {
            let k = match l.state.as_str() {
                "skipped" => "skipped",
                "waiting_approval" => "waiting",
                "declined" => "declined",
                "tool_unavailable" | "invalid_input" => "not run",
                _ => continue,
            };
            *c.entry(k).or_default() += 1;
        }
        let n = |k: &str| c.get(k).copied().unwrap_or(0).to_string();
        table(
            out,
            &["ran", "findings", "intel", "empty", "failed", "skipped", "waiting for approval", "declined", "not run"],
            vec![vec![n("ran"), n("findings"), n("intel"), n("empty"), n("failed"), n("skipped"), n("waiting"), n("declined"), n("not run")]],
        );
        let by_scope = |scope: &str| self.d.hosts.iter().filter(|h| h.meta.scope == scope && !h.meta.was_in_scope()).count();
        let names = self.d.facts_of(FactKind::Hostname).filter(|f| super::scope_str(f.rec.scope) == "in_scope").count();
        let _ = writeln!(
            out,
            "- Hosts: {} in scope, {} third party, {} waiting for approval, {} out of scope · services: {} · names in scope: {} · web roots: {}",
            by_scope("in_scope"),
            by_scope("third_party"),
            by_scope("pending_approval"),
            by_scope("out_of_scope"),
            self.d.services.len(),
            names,
            self.d.web_roots.len()
        );
        let old = self.d.hosts.iter().filter(|h| h.meta.was_in_scope()).count();
        if old > 0 {
            let _ = writeln!(out, "- Known from an earlier run and not tested in this one: {}", plural(old, "host", "hosts"));
        }
        let readable = self.d.shares.iter().filter(|s| matches!(s.access.as_str(), "read" | "read_write")).count();
        let _ = writeln!(
            out,
            "- Loot: {} readable · {} downloaded · {} found",
            plural(readable, "share", "shares"),
            plural(self.d.loot.len(), "file", "files"),
            plural(self.d.creds.len(), "secret", "secrets")
        );
        if self.d.handoffs.is_empty() {
            out.push_str("- Hand-offs to wbird: none\n");
        } else {
            let list: Vec<String> = self.d.handoffs.iter().map(|h| format!("{} ({})", self.t(&h.subject), self.t(&h.reason.replace('_', " ")))).collect();
            let _ = writeln!(out, "- Hand-offs to wbird: {}", list.join(", "));
        }
        // every egress class used, and the services contacted besides the targets
        let mut classes: BTreeMap<&str, usize> = BTreeMap::new();
        let mut contacted: BTreeSet<String> = BTreeSet::new();
        for r in self.d.runs().filter(|r| r.status != "running") {
            let (class, service) = egress(&r.lane, r.argv.first().map(String::as_str).unwrap_or(""));
            *classes.entry(class).or_default() += 1;
            contacted.extend(service);
        }
        if classes.is_empty() {
            out.push_str("- Egress: nothing ran yet\n");
        } else {
            let order = ["none", "vuln_meta", "target_osint", "llm"];
            let used: Vec<String> = order.iter().filter_map(|k| classes.get(k).map(|n| format!("`{}` ({})", k, plural(*n, "run", "runs")))).collect();
            let _ = writeln!(out, "- Egress classes used: {}", used.join(", "));
            if contacted.is_empty() {
                out.push_str("- Services contacted besides the targets: none\n");
            } else {
                let list: Vec<String> = contacted.iter().map(|s| md_escape(s)).collect();
                let _ = writeln!(out, "- Services contacted besides the targets: {}", list.join(", "));
            }
        }
        out.push('\n');
    }

    fn scope(&self, out: &mut String) {
        out.push_str("## Scope\n\n");
        // names bound to each host: resolutions, vhosts, name-based web roots
        let mut names: HashMap<String, BTreeSet<String>> = HashMap::new();
        for f in &self.d.facts {
            match &f.rec.fact {
                Fact::Resolution(r) => {
                    names.entry(r.ip.to_string()).or_default().insert(r.name.clone());
                }
                Fact::Vhost(v) => {
                    names.entry(v.ip.to_string()).or_default().insert(v.hostname.clone());
                }
                _ => {}
            }
        }
        for w in &self.d.web_roots {
            if let Some(h) = &w.hostname {
                names.entry(w.host.clone()).or_default().insert(h.clone());
            }
        }
        let mut hosts: Vec<_> = self.d.hosts.iter().filter(|h| h.meta.scope == "in_scope").collect();
        hosts.sort_by(|a, b| a.depth.cmp(&b.depth).then(ip_key(&a.host).cmp(&ip_key(&b.host))));
        out.push_str("**In scope: hosts**\n\n");
        if hosts.is_empty() {
            out.push_str("No host is in scope yet.\n\n");
        } else {
            let rows = hosts
                .iter()
                .map(|h| {
                    let n: Vec<String> = names.get(&h.host).map(|s| s.iter().map(|n| self.t(n)).collect()).unwrap_or_default();
                    vec![self.t(&h.host), dash(self.t(&h.meta.scope_reason)), h.depth.to_string(), dash(clip_list(&n, 8))]
                })
                .collect();
            table(out, &["host", "why (classify step)", "depth", "names"], rows);
        }
        let mut in_names: Vec<(String, String, String, String)> = Vec::new();
        for dm in self.d.domains.iter().filter(|d| d.meta.scope == "in_scope") {
            in_names.push((dm.name.clone(), format!("domain ({})", dm.kind.clone().unwrap_or_else(|| "?".into())), dm.meta.scope_reason.clone(), String::new()));
        }
        for f in self.d.facts_of(FactKind::Hostname).filter(|f| super::scope_str(f.rec.scope) == "in_scope") {
            if let Fact::Hostname(h) = &f.rec.fact {
                let via: Vec<String> = h.via.iter().map(|v| serde_json::to_value(v).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()).collect();
                in_names.push((h.fqdn.clone(), "hostname".into(), f.scope_reason.clone(), via.join(", ")));
            }
        }
        in_names.sort();
        out.push_str("**In scope: domains and names**\n\n");
        if in_names.is_empty() {
            out.push_str("No domain or name is in scope yet.\n\n");
        } else {
            let rows = in_names.iter().map(|(n, k, why, via)| vec![self.t(n), self.t(k), dash(self.t(why)), dash(self.t(via))]).collect();
            table(out, &["name", "kind", "why (classify step)", "seen via"], rows);
        }

        out.push_str("**/etc/hosts**\n\n");
        let eng = self.d.eng;
        match &self.d.hosts_block {
            Some((file, lines)) if !lines.is_empty() => {
                let _ = writeln!(out, "Beskar's block `# >>> beskar:{} >>>` in {}:\n", eng, self.code(file));
                for l in lines {
                    let _ = writeln!(out, "- {}", self.code(l));
                }
                let _ = writeln!(out, "\nRemove it with `beskar hosts --clean --engagement {}`.\n", eng);
            }
            Some((file, _)) => {
                let _ = writeln!(out, "No entries for this engagement in {}.\n", self.code(file));
            }
            None => {
                let _ = writeln!(out, "The hosts file was not read here; `beskar hosts --engagement {}` lists the block.\n", eng);
            }
        }
        let pinned: Vec<String> = self.d.web_roots.iter().filter(|w| w.reach.as_deref() == Some("pinned")).map(|w| self.code(&w.base_url)).collect();
        if !pinned.is_empty() {
            let _ = writeln!(out, "Reached through a pinned `Host:` header instead (not in the hosts file): {}\n", pinned.join(", "));
        }

        let old = self.old_items();
        if !old.is_empty() {
            out.push_str("**Known from an earlier run (not tested in this one)**\n\nIn scope back then. An approval or `--scope` from this run brings an item back.\n\n");
            table(out, &["item", "kind", "back then", "last seen", "approval"], old);
        }
        for (scope, title, note) in [
            ("third_party", "Third parties (listed, untested)", "Never tested without your approval, whatever the scope setting."),
            ("pending_approval", "Waiting for a scope decision", "Seen, but not linked to the target's organisation strongly enough to test on its own."),
            ("out_of_scope", "External references and out of scope (listed, not queued)", "Recorded so you know they exist; nothing runs against them."),
        ] {
            let items = self.scope_items(scope);
            let _ = writeln!(out, "**{}**\n", title);
            if items.is_empty() {
                out.push_str("None.\n\n");
                continue;
            }
            let _ = writeln!(out, "{}\n", note);
            table(out, &["item", "kind", "why (classify step)", "approval"], items);
        }
    }

    /// The approval column of the scope lists.
    fn approval_of(&self, fact_id: i64) -> String {
        match self.pending_by_fact.get(&fact_id) {
            Some(ids) => ids.iter().map(|i| format!("#{} pending", i)).collect::<Vec<_>>().join(", "),
            None if self.d.approved_facts.contains(&fact_id) => "approved".into(),
            None => "—".into(),
        }
    }

    /// Hosts, domains and hostnames that were in scope before the engagement was reopened and have
    /// not come back since.
    fn old_items(&self) -> Vec<Vec<String>> {
        let mut items: Vec<(String, &'static str, String, i64, i64)> = Vec::new();
        for f in self.d.facts.iter().filter(|f| f.recalled() && f.in_scope_or_was()) {
            let kind = match &f.rec.fact {
                Fact::Host(_) => "host",
                Fact::Domain(_) => "domain",
                Fact::Hostname(_) => "hostname",
                _ => continue,
            };
            let why = crate::fact::store::recalled_from(&f.scope_reason).map(|(_, r)| r).unwrap_or_default();
            items.push((fact_label(&f.rec.fact), kind, why.to_string(), f.last_seen, f.id));
        }
        items.sort_by_key(|x| ip_key(&x.0));
        items.into_iter().map(|(n, kind, why, seen, id)| vec![self.t(&n), kind.into(), dash(self.t(&why)), day(seen), self.approval_of(id)]).collect()
    }

    /// Hosts, domains and hostnames with one scope, for the scope lists.
    fn scope_items(&self, scope: &str) -> Vec<Vec<String>> {
        let approval = |fact_id: i64| self.approval_of(fact_id);
        let mut items: Vec<(String, Vec<String>)> = Vec::new();
        for h in self.d.hosts.iter().filter(|h| h.meta.scope == scope && !h.meta.was_in_scope()) {
            let kind = match &h.provider {
                Some(p) => format!("host ({}{})", self.t(p), if h.cdn { ", CDN" } else { "" }),
                None => "host".into(),
            };
            items.push((h.host.clone(), vec![self.t(&h.host), kind, dash(self.t(&reason_words(&h.meta.scope_reason))), approval(h.meta.fact_id)]));
        }
        for dm in self.d.domains.iter().filter(|d| d.meta.scope == scope && !d.meta.was_in_scope()) {
            items.push((dm.name.clone(), vec![self.t(&dm.name), "domain".into(), dash(self.t(&reason_words(&dm.meta.scope_reason))), approval(dm.meta.fact_id)]));
        }
        for f in self.d.facts_of(FactKind::Hostname).filter(|f| super::scope_str(f.rec.scope) == scope && !(f.recalled() && f.in_scope_or_was())) {
            let name = fact_label(&f.rec.fact);
            items.push((name.clone(), vec![self.t(&name), "hostname".into(), dash(self.t(&reason_words(&f.scope_reason))), approval(f.id)]));
        }
        items.sort_by_key(|x| ip_key(&x.0));
        items.into_iter().map(|(_, row)| row).collect()
    }

    fn hosts(&self, out: &mut String) {
        out.push_str("## Hosts & services\n\n");
        let mut svcs: Vec<_> = self.d.services.iter().collect();
        svcs.sort_by(|a, b| ip_key(&a.host).cmp(&ip_key(&b.host)).then(a.port.cmp(&b.port)).then(a.proto.cmp(&b.proto)));
        if svcs.is_empty() {
            out.push_str("No services recorded.\n\n");
        } else {
            let rows = svcs
                .iter()
                .map(|s| {
                    let cpe: Vec<String> = s.cpe.iter().map(|c| self.cell(c)).collect();
                    vec![
                        self.t(&s.host),
                        format!("{}/{}", s.port, self.t(&s.proto)),
                        match s.meta.recalled() {
                            true => format!("earlier run, {}", day(s.meta.last_seen)),
                            false => dash(self.t(s.state.as_deref().unwrap_or(""))),
                        },
                        dash(self.t(&s.canon)),
                        dash(self.t(&s.product)),
                        dash(self.t(&s.version)),
                        dash(cpe.join(" ")),
                    ]
                })
                .collect();
            table(out, &["host", "port", "state", "service", "product", "version", "cpe"], rows);
        }
        let quiet: Vec<String> = {
            let mut h: Vec<_> = self.d.hosts.iter().filter(|h| !self.d.services.iter().any(|s| s.host == h.host)).collect();
            h.sort_by_key(|x| ip_key(&x.host));
            h.iter().map(|h| format!("{} ({})", self.t(&h.host), if h.meta.was_in_scope() { "known from an earlier run".into() } else { scope_words(&h.meta.scope) })).collect()
        };
        if !quiet.is_empty() {
            let _ = writeln!(out, "Hosts with no services recorded: {}\n", quiet.join(", "));
        }
        if !self.d.web_roots.is_empty() {
            let mut roots: Vec<_> = self.d.web_roots.iter().collect();
            roots.sort_by(|a, b| ip_key(&a.host).cmp(&ip_key(&b.host)).then(a.base_url.cmp(&b.base_url)));
            let rows = roots
                .iter()
                .map(|w| {
                    vec![
                        self.cell(&w.base_url),
                        w.status.map(|s| s.to_string()).unwrap_or_else(|| "—".into()),
                        dash(self.tc(w.title.as_deref().unwrap_or(""), 80)),
                        dash(self.t(w.reach.as_deref().unwrap_or(""))),
                        w.redirect_target.as_deref().map(|r| self.cell(r)).unwrap_or_else(|| "—".into()),
                    ]
                })
                .collect();
            out.push_str("**Web roots**\n\n");
            table(out, &["web root", "status", "title", "reach", "redirects to"], rows);
        }
    }

    fn findings(&self, out: &mut String) {
        out.push_str("## Findings\n\n");
        let mut entries: BTreeMap<Key, Entry> = BTreeMap::new();
        let mut add = |cx: &Self, meta: &super::Meta, host: &str, port: Option<u16>, sev: Severity, line: Option<String>, user: Option<String>| {
            let key = match meta.run_id {
                Some(r) => Key::Run(r),
                None => Key::Lane(meta.source_lane.clone(), host.to_string()),
            };
            let run = meta.run_id.and_then(|r| cx.runs.get(&r).copied());
            let e = entries.entry(key).or_insert_with(|| Entry {
                sev,
                host: run.and_then(|r| r.host.clone()).unwrap_or_else(|| host.to_string()),
                port: run.and_then(|r| r.port).and_then(|p| u16::try_from(p).ok()).or(port),
                lane: run.map(|r| r.lane.clone()).filter(|l| !l.is_empty()).unwrap_or_else(|| meta.source_lane.clone()),
                run,
                lines: Vec::new(),
                users: Vec::new(),
                evidence: run.map(|r| r.evidence.clone()).filter(|e| !e.is_empty()).unwrap_or_else(|| meta.evidence.clone()),
                old: Some(meta.last_seen),
            });
            e.old = e.old.filter(|_| meta.recalled()).map(|t| t.max(meta.last_seen));
            e.sev = e.sev.max(sev);
            e.lines.extend(line);
            e.users.extend(user);
        };
        for c in &self.d.creds {
            let sev = if c.kind == "community_string" { Severity::Medium } else { Severity::High };
            let line = format!("{} for {} on {}: {}", kind_words(&c.kind), self.code(&c.principal), self.t(&hostport(&c.host, c.port)), self.code(&redact(&c.secret)));
            add(self, &c.meta, &c.host, c.port, sev, Some(line), None);
        }
        for h in &self.d.handoffs {
            add(self, &h.meta, &subject_host(&h.subject), None, Severity::High, Some(format!("hand-off to wbird: {} ({})", self.t(&h.subject), self.t(&h.reason.replace('_', " ")))), None);
        }
        for a in &self.d.access {
            let sev = if matches!(a.level.as_str(), "anonymous" | "guest" | "null" | "read") { Severity::Medium } else { Severity::High };
            add(self, &a.meta, &a.host, a.port, sev, Some(format!("{} access on {} as {}", self.t(&a.level), self.t(&hostport(&a.host, a.port)), self.code(&a.principal))), None);
        }
        for v in &self.d.vulns {
            let sev = Severity::from_str(&v.severity).unwrap_or(Severity::Unknown);
            let cves = if v.cves.is_empty() { String::new() } else { format!(" ({})", self.t(&v.cves.join(", "))) };
            add(self, &v.meta, &v.host, v.port, sev, Some(format!("{}: {}{}", self.code(&v.reference), self.tc(&v.title, 120), cves)), None);
        }
        for s in self.d.shares.iter().filter(|s| matches!(s.access.as_str(), "read" | "read_write")) {
            let sev = if s.access == "read_write" { Severity::High } else { Severity::Medium };
            let via = s.via.as_deref().map(|v| format!(" via {}", self.t(v))).unwrap_or_default();
            add(self, &s.meta, &s.host, None, sev, Some(format!("{} share {} on {}: {}{}", self.t(&s.proto), self.code(&s.name), self.t(&s.host), self.t(&s.access.replace('_', "-")), via)), None);
        }
        for l in &self.d.loot {
            add(self, &l.meta, &origin_host(&l.origin), None, Severity::Low, Some(format!("downloaded {} ({}, {})", self.code(&l.path), self.t(&l.kind), human_size(l.size))), None);
        }
        for m in &self.d.misconfigs {
            add(self, &m.meta, &m.host, m.port, Severity::Medium, Some(format!("{} on {}: {}", self.code(&m.kind), self.t(&hostport(&m.host, m.port)), dash(self.tc(&m.detail, 120)))), None);
        }
        for p in &self.d.policies {
            add(self, &p.meta, &p.host, None, Severity::Info, Some(format!("password policy on {}: {}", self.t(&p.host), policy_words(p))), None);
        }
        for u in &self.d.users {
            add(self, &u.meta, "", None, Severity::Info, None, Some(u.principal.clone()));
        }
        // runs classified `finding` by their own success condition, with no high-value fact
        let with_facts: BTreeSet<i64> = entries.keys().filter_map(|k| if let Key::Run(r) = k { Some(*r) } else { None }).collect();
        let before = |r: &RunItem| self.d.recall.as_ref().is_some_and(|x| r.started.unwrap_or(0) < x.at);
        for r in self.d.runs().filter(|r| r.status == "finding" && !with_facts.contains(&r.id)) {
            // the same lane found it again in this run
            if before(r) && self.d.runs().any(|x| x.status == "finding" && !before(x) && (&x.lane, &x.host, x.port) == (&r.lane, &r.host, r.port)) {
                continue;
            }
            entries.insert(
                Key::Run(r.id),
                Entry {
                    sev: Severity::Unknown,
                    host: r.host.clone().unwrap_or_default(),
                    port: r.port.and_then(|p| u16::try_from(p).ok()),
                    lane: r.lane.clone(),
                    run: Some(r),
                    lines: vec!["classified as a finding by the lane's own success condition".into()],
                    users: Vec::new(),
                    evidence: r.evidence.clone(),
                    old: r.started.filter(|_| before(r)),
                },
            );
        }
        if entries.is_empty() {
            out.push_str("No findings.\n\n");
            return;
        }
        let mut list: Vec<Entry> = entries.into_values().collect();
        list.sort_by(|a, b| b.sev.cmp(&a.sev).then(ip_key(&a.host).cmp(&ip_key(&b.host))).then(a.port.cmp(&b.port)).then(a.lane.cmp(&b.lane)));
        for (i, e) in list.iter().enumerate() {
            let proto = e.run.and_then(|r| r.proto.clone()).map(|p| format!("/{}", p)).unwrap_or_default();
            let place = if e.host.is_empty() { "—".to_string() } else { format!("{}{}", hostport(&e.host, e.port), if e.port.is_some() { proto } else { String::new() }) };
            let lane = if e.lane.is_empty() { "seed / derivation".to_string() } else { e.lane.clone() };
            let _ = writeln!(out, "### {}. {} · {} · {}\n", i + 1, sev_word(e.sev), self.t(&place), self.t(&lane));
            if let Some(t) = e.old {
                let _ = writeln!(out, "- from an earlier run, last seen {}; not seen again in this one", day(t));
            }
            for l in &e.lines {
                let _ = writeln!(out, "- {}", l);
            }
            if !e.users.is_empty() {
                let users: Vec<String> = e.users.iter().map(|u| self.code(u)).collect();
                let _ = writeln!(out, "- users ({}): {}", e.users.len(), clip_list(&users, 12));
            }
            let _ = writeln!(out, "- evidence: {}", dash(self.tc(&e.evidence, 200)));
            match e.run {
                Some(r) => {
                    let _ = writeln!(out, "- command: {}", run_command(self, r));
                    let _ = writeln!(out, "- raw output: {}\n", if r.output_path.is_empty() { "not recorded".to_string() } else { self.code(&r.output_path) });
                }
                None => out.push_str("- command: none recorded (seed, operator input or a derivation)\n- raw output: none\n\n"),
            }
        }
    }

    fn vulns(&self, out: &mut String) {
        out.push_str("## Vulnerabilities\n\n");
        if self.d.vulns.is_empty() {
            out.push_str("No CVE candidates.\n\n");
            return;
        }
        let mut v: Vec<_> = self.d.vulns.iter().collect();
        v.sort_by(|a, b| {
            let sa = Severity::from_str(&a.severity).unwrap_or(Severity::Unknown);
            let sb = Severity::from_str(&b.severity).unwrap_or(Severity::Unknown);
            sb.cmp(&sa).then(ip_key(&a.host).cmp(&ip_key(&b.host))).then(a.port.cmp(&b.port)).then(a.reference.cmp(&b.reference))
        });
        let rows = v
            .iter()
            .map(|v| {
                let place = v.web_root.clone().unwrap_or_else(|| hostport(&v.host, v.port));
                vec![
                    self.t(&place),
                    self.cell(&v.reference),
                    dash(self.tc(&v.title, 100)),
                    dash(self.t(&v.cves.join(", "))),
                    self.t(&v.severity),
                    yes(v.kev),
                    yes(v.poc),
                    v.template.as_deref().map(|t| self.cell(t)).unwrap_or_else(|| "—".into()),
                    v.epss.map(|e| format!("{:.2}", e)).unwrap_or_else(|| "—".into()),
                    dash(self.t(&v.source)),
                ]
            })
            .collect();
        table(out, &["where", "reference", "title", "CVEs", "severity", "KEV", "PoC", "template", "EPSS", "source"], rows);
    }

    fn shares(&self, out: &mut String) {
        out.push_str("## Shares & loot\n\n");
        if self.d.shares.is_empty() && self.d.loot.is_empty() && self.d.creds.is_empty() {
            out.push_str("No shares, loot or secrets.\n\n");
            return;
        }
        if !self.d.shares.is_empty() {
            let mut s: Vec<_> = self.d.shares.iter().collect();
            s.sort_by(|a, b| ip_key(&a.host).cmp(&ip_key(&b.host)).then(a.proto.cmp(&b.proto)).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
            let rows = s
                .iter()
                .map(|s| {
                    let sample: Vec<String> = s.entries_sample.iter().map(|e| self.cell(e)).collect();
                    let entries = match (s.entry_count, sample.is_empty()) {
                        (None, true) => "—".to_string(),
                        (n, _) => format!("{}{}", n.map(|n| format!("{}: ", n)).unwrap_or_default(), clip_list(&sample, 5)),
                    };
                    vec![
                        self.t(&s.host),
                        self.t(&s.proto),
                        self.cell(&s.name),
                        self.t(&s.access.replace('_', "-")),
                        dash(self.t(s.via.as_deref().unwrap_or(""))),
                        dash(self.tc(s.comment.as_deref().unwrap_or(""), 60)),
                        entries,
                    ]
                })
                .collect();
            out.push_str("**Shares**\n\n");
            table(out, &["host", "proto", "share", "access", "via", "comment", "entries"], rows);
        }
        if !self.d.loot.is_empty() {
            let rows = self.d.loot.iter().map(|l| vec![self.cell(&l.path), self.t(&l.kind), human_size(l.size), self.cell(&l.origin)]).collect();
            out.push_str("**Downloaded files**\n\n");
            table(out, &["file", "kind", "size", "from"], rows);
        }
        if !self.d.creds.is_empty() {
            out.push_str("**Secrets found** (redacted to 4 characters and the length)\n\n");
            table(out, &["where", "principal", "kind", "secret", "found by"], self.cred_rows());
        }
    }

    fn cred_rows(&self) -> Vec<Vec<String>> {
        self.d
            .creds
            .iter()
            .map(|c| vec![self.t(&hostport(&c.host, c.port)), self.cell(&c.principal), self.t(&c.kind), self.cell(&redact(&c.secret)), dash(self.t(&c.meta.source_lane))])
            .collect()
    }

    fn access(&self, out: &mut String) {
        out.push_str("## Access & creds\n\n");
        let defaults: Vec<_> = self.d.creds.iter().filter(|c| c.kind == "default_login").collect();
        let artifacts: Vec<_> = self.d.creds.iter().filter(|c| c.kind != "default_login").collect();
        if self.d.access.is_empty() && self.d.creds.is_empty() && self.d.handoffs.is_empty() {
            out.push_str("No access or credentials found.\n\n");
            return;
        }
        if !self.d.access.is_empty() {
            out.push_str("**Anonymous and guest access** (amban2 keeps working these itself)\n\n");
            let rows = self
                .d
                .access
                .iter()
                .map(|a| vec![self.t(&a.host), a.port.map(|p| p.to_string()).unwrap_or_else(|| "—".into()), self.cell(&a.principal), self.t(&a.level), dash(self.t(&a.meta.source_lane))])
                .collect();
            table(out, &["host", "port", "principal", "level", "found by"], rows);
        }
        if !defaults.is_empty() {
            out.push_str("**Default-credential hits** → hand to wbird\n\n");
            let rows = defaults
                .iter()
                .map(|c| vec![self.t(&hostport(&c.host, c.port)), dash(self.t(c.service.as_deref().unwrap_or(""))), self.cell(&c.principal), self.cell(&redact(&c.secret)), dash(self.tc(&c.meta.evidence, 120))])
                .collect();
            table(out, &["where", "service", "principal", "secret", "evidence"], rows);
        }
        if !artifacts.is_empty() {
            out.push_str("**Credential artifacts** → hand to wbird\n\n");
            let rows = artifacts
                .iter()
                .map(|c| {
                    vec![
                        self.t(&hostport(&c.host, c.port)),
                        self.cell(&c.principal),
                        self.t(&c.kind),
                        self.cell(&redact(&c.secret)),
                        dash(self.t(&c.meta.source_lane)),
                        dash(self.tc(&c.meta.evidence, 120)),
                    ]
                })
                .collect();
            table(out, &["where", "principal", "kind", "secret", "found by", "evidence"], rows);
        }
        if !self.d.handoffs.is_empty() {
            out.push_str("**Hand-offs** (subjects marked `ready_for_wbird`; every other lane kept running)\n\n");
            let rows = self.d.handoffs.iter().map(|h| vec![self.t(&h.subject), self.t(&h.reason.replace('_', " ")), dash(self.t(&h.meta.source_lane))]).collect();
            table(out, &["subject", "reason", "raised by"], rows);
        }
        let ready: Vec<String> = self.d.lane_runs.iter().filter(|l| l.state == "ready_for_wbird").map(|l| format!("{} (#{})", self.code(&l.lane_id), l.id)).collect();
        if !ready.is_empty() {
            let _ = writeln!(out, "Lanes that ended `ready_for_wbird`: {}\n", ready.join(", "));
        }
    }

    fn ad(&self, out: &mut String) {
        out.push_str("## Active Directory\n\n");
        let domains: Vec<_> = self.d.domains.iter().filter(|d| d.has_info).collect();
        let skew = self
            .d
            .facts_of(FactKind::ClockSkew)
            .filter_map(|f| match &f.rec.fact {
                Fact::ClockSkew(c) => Some((c.ip.to_string(), c.skew_secs)),
                _ => None,
            })
            .collect::<Vec<_>>();
        let smb = self.d.smb();
        if domains.is_empty() && self.d.dcs.is_empty() && self.d.users.is_empty() && self.d.policies.is_empty() {
            out.push_str("No Active Directory evidence: no domain info, domain controllers, users or password policy.\n\n");
        }
        if !domains.is_empty() {
            out.push_str("**Domains**\n\n");
            let o = |s: &Option<String>| dash(self.t(s.as_deref().unwrap_or("")));
            let rows = domains.iter().map(|d| vec![self.t(&d.name), o(&d.netbios), o(&d.sid), o(&d.functional_level), o(&d.forest), o(&d.base_dn)]).collect();
            table(out, &["domain", "NetBIOS", "SID", "functional level", "forest", "base DN"], rows);
        }
        if !self.d.dcs.is_empty() {
            out.push_str("**Domain controllers**\n\n");
            let rows = self
                .d
                .dcs
                .iter()
                .map(|dc| {
                    let ports: Vec<String> = self.d.ports_of(&dc.host).iter().map(u16::to_string).collect();
                    let srv: Vec<String> = dc.srv_evidence.iter().map(|s| self.cell(s)).collect();
                    vec![self.t(&dc.host), self.t(&dc.domain), dash(self.t(&dc.roles.join(", "))), dash(ports.join(", ")), dash(clip_list(&srv, 4))]
                })
                .collect();
            table(out, &["host", "domain", "roles", "ports", "SRV evidence"], rows);
        }
        if !self.d.users.is_empty() {
            let _ = writeln!(out, "**Users ({})**\n", self.d.users.len());
            let _ = writeln!(out, "{}\n", naming_words(self.d));
            let mut users: Vec<_> = self.d.users.iter().collect();
            users.sort_by(|a, b| a.domain.cmp(&b.domain).then(a.principal.to_lowercase().cmp(&b.principal.to_lowercase())));
            let rows = users
                .iter()
                .map(|u| vec![self.cell(&u.principal), dash(self.t(u.domain.as_deref().unwrap_or(""))), dash(self.tc(u.display_name.as_deref().unwrap_or(""), 60)), dash(self.t(&u.sources.join(", ")))])
                .collect();
            table(out, &["principal", "domain", "display name", "sources"], rows);
        }
        if !self.d.policies.is_empty() {
            out.push_str("**Password policy** (wbird plans any spraying around the lockout)\n\n");
            let n = |v: Option<i64>| v.map(|v| v.to_string()).unwrap_or_else(|| "—".into());
            let rows = self
                .d
                .policies
                .iter()
                .map(|p| vec![self.t(&p.host), n(p.lockout_threshold), n(p.lockout_window_min), n(p.min_length), p.complexity.map(yes).unwrap_or_else(|| "—".into())])
                .collect();
            table(out, &["host", "lockout threshold", "lockout window (min)", "min length", "complexity"], rows);
        }
        if !smb.is_empty() {
            out.push_str("**SMB signing and relay**\n\n");
            let b = |v: Option<bool>| match v {
                Some(true) => "yes".to_string(),
                Some(false) => "**no**".to_string(),
                None => "not checked".to_string(),
            };
            let s1 = |v: Option<bool>| match v {
                Some(true) => "**yes**".to_string(),
                Some(false) => "no".to_string(),
                None => "not checked".to_string(),
            };
            let rows = smb.iter().map(|s| vec![self.t(&s.host), s.port.to_string(), b(s.signing_required), s1(s.smbv1)]).collect();
            table(out, &["host", "port", "signing required", "SMBv1"], rows);
            if self.d.relay_targets.is_empty() {
                out.push_str("Relay targets: none (no in-scope host without SMB signing).\n\n");
            } else {
                let t: Vec<String> = self.d.relay_targets.iter().map(|h| self.t(h)).collect();
                let _ = writeln!(out, "Relay targets (signing not required, in scope): {}\n", t.join(", "));
            }
        }
        if !skew.is_empty() {
            let s: Vec<String> = skew.iter().map(|(h, s)| format!("{} {:+} s", self.t(h), s)).collect();
            let _ = writeln!(out, "**Clock skew** (Kerberos needs it within 5 minutes): {}\n", s.join(", "));
        }
    }

    fn notes(&self, out: &mut String) {
        out.push_str("## Operator notes\n\n");
        let hits = super::note_hits(self.d);
        if hits.is_empty() {
            out.push_str("No `beskar teach` note matches this engagement.\n");
        }
        for (note, subjects) in &hits {
            let subjects: Vec<String> = subjects.iter().map(|s| self.t(s)).collect();
            let _ = writeln!(out, "- {}: {} (matches {})", self.code(&note.key), self.t(&note.note), clip_list(&subjects, 5));
        }
        out.push('\n');
    }

    fn tried(&self, out: &mut String) {
        out.push_str("## Everything we tried\n\nEvery lane run, including the ones that found nothing: negatives are recorded on purpose.\n\n");
        if self.d.lane_runs.is_empty() && self.d.other_runs.is_empty() {
            out.push_str("Nothing ran yet.\n\n");
            return;
        }
        let mut rows: Vec<Vec<String>> = Vec::new();
        for l in &self.d.lane_runs {
            let run = l.run.as_ref();
            let took = run.and_then(|r| r.secs).or_else(|| match (l.started, l.finished) {
                (Some(s), Some(f)) if f >= s => Some((f - s) as f64),
                _ => None,
            });
            rows.push(vec![
                l.id.to_string(),
                self.cell(&l.lane_id),
                self.t(&self.label(l.trigger_fact_id)),
                self.t(&l.mode),
                self.t(&l.state),
                dash(self.t(run.map(|r| r.status.as_str()).unwrap_or(""))),
                dash(self.tc(&l.reason, 80)),
                took.map(fmt_secs).unwrap_or_else(|| "—".into()),
                dash(self.tc(run.map(|r| r.evidence.as_str()).unwrap_or(""), 100)),
            ]);
        }
        for r in &self.d.other_runs {
            let state = match r.lane_run_id {
                Some(l) => format!("earlier attempt of #{}", l),
                None => "legacy run".into(),
            };
            let place = r.host.as_deref().map(|h| {
                let port = r.port.and_then(|p| u16::try_from(p).ok());
                format!("{}{}", hostport(h, port), if port.is_some() { r.proto.as_deref().map(|p| format!("/{}", p)).unwrap_or_default() } else { String::new() })
            });
            rows.push(vec![
                "—".into(),
                self.cell(&r.lane),
                dash(self.t(place.as_deref().unwrap_or(""))),
                dash(self.t(r.mode.as_deref().unwrap_or(""))),
                state,
                dash(self.t(&r.status)),
                "—".into(),
                r.secs.map(fmt_secs).unwrap_or_else(|| "—".into()),
                dash(self.tc(&r.evidence, 100)),
            ]);
        }
        table(out, &["#", "lane", "subject", "mode", "state", "result", "reason", "took", "evidence"], rows);
    }
}

/// The egress class of a run and the service it contacts besides the target, inferred from the
/// lane id and the tool: `net::endpoints` names the lanes behind each OSINT endpoint.
fn egress(lane: &str, argv0: &str) -> (&'static str, Option<String>) {
    let tool = argv0.rsplit(['/', '\\']).next().unwrap_or(argv0);
    for ep in endpoints::ENDPOINTS {
        if ep.why.split(':').next() == Some(lane) {
            let class = match ep.purpose {
                Purpose::TargetOsint => "target_osint",
                Purpose::VulnMeta => "vuln_meta",
                _ => continue,
            };
            return (class, Some(endpoints::host_of(ep.url).to_string()));
        }
    }
    if lane == "vulnx" || tool == "vulnx" {
        let host = endpoints::get("vulnx-api").map(|e| endpoints::host_of(e.url).to_string()).unwrap_or_else(|| "api.securitycontext.com".into());
        return ("vuln_meta", Some(host));
    }
    if lane == "subdomain-passive" || tool == "subfinder" {
        return ("target_osint", Some("subfinder's passive sources".into()));
    }
    if lane == "llm-suggest" {
        return ("llm", Some("the LLM at BESKAR_LLM_URL".into()));
    }
    ("none", None)
}

fn run_command(cx: &Ctx, r: &RunItem) -> String {
    if !r.argv.is_empty() {
        cx.code(&shell_join(&r.argv))
    } else if !r.cmd.is_empty() {
        cx.code(&r.cmd)
    } else {
        "not recorded".into()
    }
}

/// argv as one copy-pasteable line: tokens with shell-special characters are single-quoted.
pub fn shell_join(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if !a.is_empty() && a.chars().all(|c| c.is_ascii_alphanumeric() || "_./:=@%+,-{}".contains(c)) {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn table(out: &mut String, head: &[&str], rows: Vec<Vec<String>>) {
    let _ = writeln!(out, "| {} |", head.join(" | "));
    let _ = writeln!(out, "|{}|", vec!["---"; head.len()].join("|"));
    for r in rows {
        let _ = writeln!(out, "| {} |", r.join(" | "));
    }
    out.push('\n');
}

fn dash(s: String) -> String {
    if s.trim().is_empty() {
        "—".into()
    } else {
        s
    }
}

fn yes(b: bool) -> String {
    if b { "yes" } else { "—" }.into()
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", n, if n == 1 { one } else { many })
}

/// At most `n` characters, with `…` when cut.
fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

/// The first `n` items joined, and how many more there are.
fn clip_list(items: &[String], n: usize) -> String {
    let mut s = items.iter().take(n).cloned().collect::<Vec<_>>().join(", ");
    if items.len() > n {
        let _ = write!(s, " (+{} more)", items.len() - n);
    }
    s
}

fn hostport(host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) if host.contains(':') => format!("[{}]:{}", host, p),
        Some(p) => format!("{}:{}", host, p),
        None => host.to_string(),
    }
}

/// The host of a hand-off subject: `10.0.0.5`, `10.0.0.5:8080` or `[::1]:8080`.
fn subject_host(subject: &str) -> String {
    let s = subject.trim();
    if s.parse::<std::net::IpAddr>().is_ok() {
        return s.to_string();
    }
    if let Some(rest) = s.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_string();
    }
    s.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or_else(|| s.to_string())
}

/// The host of a loot origin URL (`smb://10.0.0.5/Public` → `10.0.0.5`).
fn origin_host(origin: &str) -> String {
    url::Url::parse(origin).ok().and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_string())).unwrap_or_default()
}

fn human_size(b: i64) -> String {
    let b = b.max(0) as f64;
    if b < 1024.0 {
        format!("{} B", b as i64)
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KiB", b / 1024.0)
    } else {
        format!("{:.1} MiB", b / (1024.0 * 1024.0))
    }
}

fn fmt_secs(s: f64) -> String {
    if s < 60.0 {
        format!("{:.1} s", s)
    } else if s < 3600.0 {
        format!("{} m {:02} s", (s / 60.0) as i64, (s as i64) % 60)
    } else {
        format!("{} h {:02} m", (s / 3600.0) as i64, ((s as i64) % 3600) / 60)
    }
}

fn sev_word(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
        Severity::Unknown => "UNRATED",
    }
}

fn kind_words(kind: &str) -> &'static str {
    match kind {
        "password" => "password",
        "ntlm_hash" => "NTLM hash",
        "cracked" => "cracked password",
        "community_string" => "SNMP community",
        "default_login" => "default login",
        "api_key" => "API key",
        "private_key" => "private key",
        _ => "secret",
    }
}

fn policy_words(p: &super::PolicyRow) -> String {
    let n = |v: Option<i64>| v.map(|v| v.to_string()).unwrap_or_else(|| "?".into());
    format!(
        "lockout after {} attempts for {} min, minimum length {}, complexity {}",
        n(p.lockout_threshold),
        n(p.lockout_window_min),
        n(p.min_length),
        match p.complexity {
            Some(true) => "on",
            Some(false) => "off",
            None => "?",
        }
    )
}

fn naming_words(d: &EngagementData) -> String {
    match d.naming() {
        Some(n) if super::naming::PATTERNS.contains(&n.pattern.as_str()) => {
            format!("Naming convention: `{}` (confidence {:.2}, from {} users with a two-word display name).", n.pattern, n.confidence, n.basis)
        }
        Some(n) => format!(
            "Naming convention: no first/last pattern; principals are mostly `{}` (confidence {:.2} over {} principals).",
            n.pattern, n.confidence, n.basis
        ),
        None => "Naming convention: too few users to infer one (needs 3).".into(),
    }
}

/// The injection corpus: HTML tags, `javascript:` links, image syntax, fence breakers, HTML
/// comments, table-pipe breakers, entities, bidi overrides and terminal escapes.
#[cfg(test)]
pub(crate) const INJECTION_CORPUS: &[&str] = &[
        "<img src=http://10.10.14.9/p>",
        "<script>alert(1)</script>",
        "[click](javascript:alert(1))",
        "![x](http://10.10.14.9/pixel.png)",
        "```\n# not a heading\n```",
        "~~~ fence",
        "<!-- hidden -->",
        "a | b | c",
        "| --- |",
        "# heading",
        "*bold* _it_ ~~strike~~",
        "&lt;img src=x&gt; &#x202E;",
        "admin\u{202E}txt.exe",
        "\x1b]52;c;ZXZpbA==\x07\x1b[31mred\x1b[0m",
        "line1\r\nline2\n\n## injected section",
        "<http://10.10.14.9/autolink>",
        "\\`escaped backslash",
        "zero\u{200B}width\u{FEFF}",
];

#[cfg(test)]
mod tests {
    use super::*;
    const CORPUS: &[&str] = INJECTION_CORPUS;

    #[test]
    fn md_escape_neutralises_the_corpus() {
        for raw in CORPUS {
            let e = md_escape(raw);
            assert!(!e.contains('\n') && !e.contains('\r'), "{:?} → {:?} keeps a line break", raw, e);
            assert!(!e.chars().any(hidden), "{:?} → {:?} keeps a hidden character", raw, e);
            // every markdown/HTML metacharacter is preceded by a backslash
            let chars: Vec<char> = e.chars().collect();
            let mut i = 0;
            while i < chars.len() {
                if chars[i] == '\\' {
                    assert!(i + 1 < chars.len(), "{:?}: dangling backslash", raw);
                    i += 2;
                    continue;
                }
                assert!(!"`*_[]<>|#&~".contains(chars[i]), "{:?} → {:?}: unescaped {:?}", raw, e, chars[i]);
                i += 1;
            }
        }
        assert_eq!(md_escape("<img src=x>"), "\\<img src=x\\>");
        assert_eq!(md_escape("a|b\nc"), "a\\|b c");
        assert_eq!(md_escape("[x](javascript:alert(1))"), "\\[x\\](javascript:alert(1))");
        assert_eq!(md_escape("plain 10.0.0.5:445 Samba smbd 4.23"), "plain 10.0.0.5:445 Samba smbd 4.23");
    }

    #[test]
    fn code_spans_are_never_broken_out_of() {
        for raw in CORPUS.iter().chain(["`", "``", "a ` b `` c", " lead", "trail ", " both ", "`edge`"].iter()) {
            let span = code_span(raw);
            let fence_len = span.chars().take_while(|c| *c == '`').count();
            assert!(fence_len >= 1);
            let fence = "`".repeat(fence_len);
            assert!(span.ends_with(&fence));
            let inner = &span[fence_len..span.len() - fence_len];
            // no backtick run inside is as long as the fence
            let longest = inner.split(|c| c != '`').map(str::len).max().unwrap_or(0);
            assert!(longest < fence_len, "{:?} → {:?}", raw, span);
            assert!(!span.contains('\n') && !span.chars().any(hidden), "{:?} → {:?}", raw, span);
        }
        assert_eq!(code_span("smbclient -N -L //10.0.0.5"), "`smbclient -N -L //10.0.0.5`");
        assert_eq!(code_span("a`b"), "``a`b``");
        assert_eq!(code_span("`x`"), "`` `x` ``");
        assert_eq!(code_span(""), "(empty)");
        assert_eq!(code_cell("a|b"), "`a\\|b`");
    }

    #[test]
    fn shell_join_quotes_only_what_needs_it() {
        let argv: Vec<String> = ["smbclient", "-N", "//10.0.0.5/Public", "-c", "recurse ON; ls", "it's"].iter().map(|s| s.to_string()).collect();
        assert_eq!(shell_join(&argv), "smbclient -N //10.0.0.5/Public -c 'recurse ON; ls' 'it'\\''s'");
        assert_eq!(shell_join(&["".to_string()]), "''");
    }

    #[test]
    fn egress_is_inferred_from_the_endpoint_table() {
        assert_eq!(egress("subdomain-crtsh", "curl"), ("target_osint", Some("crt.sh".to_string())));
        assert_eq!(egress("rdap-ip", "curl"), ("target_osint", Some("rdap.org".to_string())));
        assert_eq!(egress("asn-lookup", "whois"), ("target_osint", Some("whois.cymru.com".to_string())));
        assert_eq!(egress("vulnx", "/root/go/bin/vulnx"), ("vuln_meta", Some("api.securitycontext.com".to_string())));
        assert_eq!(egress("subdomain-passive", "subfinder").0, "target_osint");
        assert_eq!(egress("smb-share-ls", "smbclient"), ("none", None));
    }

    #[test]
    fn small_formatters() {
        assert_eq!(redact("Anvil#Deploy2026"), "Anvi…(16 chars)");
        assert_eq!(redact("admin"), "ad…(5 chars)");
        assert_eq!(redact("abc"), "a…(3 chars)");
        assert_eq!(fmt_secs(4.25), "4.2 s");
        assert_eq!(fmt_secs(192.0), "3 m 12 s");
        assert_eq!(fmt_secs(3720.0), "1 h 02 m");
        assert_eq!(human_size(212), "212 B");
        assert_eq!(human_size(2048), "2.0 KiB");
        assert_eq!(hostport("::1", Some(80)), "[::1]:80");
        assert_eq!(origin_host("smb://172.30.77.20/deploy"), "172.30.77.20");
        assert_eq!(subject_host("10.0.0.5:8080"), "10.0.0.5");
        assert_eq!(subject_host("[::1]:8080"), "::1");
        assert_eq!(subject_host("::1"), "::1");
        assert_eq!(clip("abcdef", 4), "abc…");
    }
}

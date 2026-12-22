//! `beskar history`: every target of every engagement, from the v2 store. Per-host counts come
//! from the views (`v_services`, `v_findings`), the rows from the kept `targets` table, which
//! mirrors the `host` facts and keeps the legacy hostname targets.
use crate::engagement::{self, Session};
use crate::ui;

pub fn run() -> i32 {
    let Some(s) = Session::open_or_report() else { return 1 };
    let rows = match s.read(engagement::history) {
        Ok(r) => r,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    if rows.is_empty() {
        ui::meh("empty ledger. go hunt something.");
        return 0;
    }
    println!(
        "  {:<6} {:<28} {:<16} {:<17} {:>5} {:>5} {:>8} {:>5}",
        ui::bold("eng"),
        ui::bold("target"),
        "scope",
        "last hunt",
        "svcs",
        "runs",
        "bounties",
        "vulns"
    );
    for h in rows {
        println!(
            "  {:<6} {:<28} {:<16} {:<17} {:>5} {:>5} {:>8} {:>5}",
            format!("#{}", h.eng),
            ui::trunc(&h.host, 28),
            h.scope,
            ui::fmt_ts(h.last_seen),
            h.services,
            h.runs,
            ui::gold(&h.bounties.to_string()),
            h.vulns
        );
    }
    0
}

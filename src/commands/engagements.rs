//! `beskar engagements`: every engagement in the store, with counts from the views (`v_services`,
//! `v_findings`, `v_approvals_pending`). Engagements of the old store are included since the cutover.
use super::fmt_bytes;
use crate::engagement::{self, Session};
use crate::ui;

pub fn run() -> i32 {
    let Some(s) = Session::open_or_report() else { return 1 };
    let rows = match s.read(engagement::engagements) {
        Ok(r) => r,
        Err(e) => {
            ui::fail(&e);
            return 1;
        }
    };
    if rows.is_empty() {
        ui::meh("no engagements yet. the first hunt starts one.");
    } else {
        let now = ui::now();
        println!(
            "  {:<6} {:<28} {:<17} {:<17} {:>7} {:>5} {:>5} {:>7}",
            ui::bold("id"),
            "label",
            "created",
            "last touched",
            "targets",
            "svcs",
            "vulns",
            "pending"
        );
        for e in &rows {
            let stale = if engagement::is_stale(e.last_touched, now) { format!("  {}", ui::dim("stale (> 90 days)")) } else { String::new() };
            println!(
                "  {:<6} {:<28} {:<17} {:<17} {:>7} {:>5} {:>5} {:>7}{}",
                format!("#{}", e.id),
                ui::trunc(e.label.as_deref().unwrap_or("-"), 28),
                ui::fmt_ts(e.created),
                ui::fmt_ts(e.last_touched),
                e.targets,
                e.services,
                e.vulns,
                e.pending,
                stale
            );
        }
    }
    // the quota counts the store only; the old engine's file kept by the cutover is listed apart
    let path = s.store().path().to_path_buf();
    let used = engagement::file_bytes(&path);
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let kept = path.with_file_name(crate::fact::migrate::LEGACY_KEPT_FILE);
    let kept = if kept.is_file() { format!(" · the old engine's store kept as {} ({})", crate::fact::migrate::LEGACY_KEPT_FILE, fmt_bytes(engagement::file_bytes(&kept))) } else { String::new() };
    println!("  {}", ui::dim(&format!("store {} ({}) of {} GB quota{}", fmt_bytes(used), name, engagement::DEFAULT_QUOTA_GB, kept)));
    if engagement::over_threshold(used, engagement::quota_bytes(engagement::DEFAULT_QUOTA_GB)) {
        ui::warn("past 75% of the default quota. hunts offer to clear engagements older than 3 months, one pick at a time.");
    }
    0
}

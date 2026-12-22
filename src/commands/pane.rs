//! `beskar pane --dir <abs lane dir> <lane_run_id>`: tails a lane's `live` + `state.json` in a
//! themed ratatui view. The hunt opens it in a tmux pane (`panes::Panes`); it can also be run by
//! hand on any lane dir. It reads no database.
use crate::panes::view::{self, RunOpts};
use crate::tui::caps::CapsOpts;
use crate::tui::theme::ThemeName;
use std::path::PathBuf;
use std::time::Duration;

pub const USAGE: &str = "usage: beskar pane --dir <absolute lane dir> [--calm] [--color auto|truecolor|256|16|none] [--ascii] [--theme deep-space|phosphor|graphite] [--close-after <secs>] <lane_run_id>";

/// What the command line asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaneArgs {
    pub dir: PathBuf,
    pub lane_run_id: i64,
    pub opts: RunOpts,
}

/// Parse `beskar pane`'s arguments (everything after `pane`).
pub fn parse(args: &[String]) -> Result<PaneArgs, String> {
    let mut dir: Option<PathBuf> = None;
    let mut id: Option<i64> = None;
    let mut opts = RunOpts { caps: CapsOpts::from_args(args)?, ..RunOpts::default() };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or_else(|| format!("{} needs a value", name));
        match a.as_str() {
            "--dir" => {
                if dir.is_some() {
                    return Err("--dir given twice".into());
                }
                dir = Some(PathBuf::from(value("--dir")?));
            }
            "--theme" => {
                let v = value("--theme")?;
                opts.theme = ThemeName::parse(&v).ok_or_else(|| format!("--theme takes deep-space, phosphor or graphite (got `{}`)", v.escape_debug()))?;
            }
            "--close-after" => {
                let v = value("--close-after")?;
                let secs: u64 = v.parse().map_err(|_| format!("--close-after takes seconds (got `{}`)", v.escape_debug()))?;
                opts.close_after = Duration::from_secs(secs.min(24 * 3600));
            }
            // read by CapsOpts::from_args above
            "--color" | "--colour" => {
                value("--color")?;
            }
            "--calm" | "--ascii" => {}
            s if s.starts_with("--color=") || s.starts_with("--colour=") => {}
            s if s.starts_with('-') => return Err(format!("unknown flag `{}`", s.escape_debug())),
            s => {
                if id.is_some() {
                    return Err(format!("unexpected argument `{}`", s.escape_debug()));
                }
                id = Some(s.parse().map_err(|_| format!("`{}` is not a lane run id", s.escape_debug()))?);
            }
        }
    }
    let dir = dir.ok_or("--dir <absolute lane dir> is required")?;
    let lane_run_id = id.ok_or("the lane run id is required")?;
    if opts.close_after.is_zero() {
        opts.close_after = Duration::from_secs(1);
    }
    Ok(PaneArgs { dir, lane_run_id, opts })
}

pub fn run(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", USAGE);
        println!("  A themed view of one lane: its live output and state, never the database.");
        println!("  The hunt opens one in a tmux pane for each lane with `pane = true` (at most 4).");
        return 0;
    }
    match parse(args) {
        Ok(a) => view::run(&a.dir, a.lane_run_id, &a.opts),
        Err(e) => {
            eprintln!("beskar pane: {}", e);
            eprintln!("{}", USAGE);
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::caps::ColorChoice;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn the_supervisor_argv_parses() {
        let a = parse(&args(&["--dir", "/d/loot/7/42", "42"])).unwrap();
        assert_eq!(a.dir, PathBuf::from("/d/loot/7/42"));
        assert_eq!(a.lane_run_id, 42);
        assert_eq!(a.opts, RunOpts::default());
    }

    #[test]
    fn flags_reach_the_view() {
        let a = parse(&args(&["--calm", "--color", "256", "--ascii", "--theme", "phosphor", "--close-after", "5", "--dir", "/d/loot/7/42", "42"])).unwrap();
        assert!(a.opts.caps.calm && a.opts.caps.ascii);
        assert_eq!(a.opts.caps.color, ColorChoice::parse("256").unwrap());
        assert_eq!(a.opts.theme, ThemeName::Phosphor);
        assert_eq!(a.opts.close_after, Duration::from_secs(5));
    }

    #[test]
    fn bad_command_lines_are_refused() {
        for bad in [
            vec!["42"],
            vec!["--dir", "/d/loot/7/42"],
            vec!["--dir"],
            vec!["--dir", "/a", "--dir", "/b", "1"],
            vec!["--dir", "/d/loot/7/42", "forty-two"],
            vec!["--dir", "/d/loot/7/42", "42", "43"],
            vec!["--dir", "/d/loot/7/42", "--frobnicate", "42"],
            vec!["--dir", "/d/loot/7/42", "--color", "lots", "42"],
            vec!["--dir", "/d/loot/7/42", "--theme", "pink", "42"],
            vec!["--dir", "/d/loot/7/42", "--close-after", "-3", "42"],
        ] {
            assert!(parse(&args(&bad)).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn an_invalid_dir_exits_2_before_touching_the_terminal() {
        assert_eq!(run(&args(&["--dir", "relative/loot/7/42", "42"])), 2);
        assert_eq!(run(&args(&["--dir", "/d/loot/7/../7/42", "42"])), 2);
        assert_eq!(run(&args(&["--dir", "/d/loot/7/42", "41"])), 2);
    }
}

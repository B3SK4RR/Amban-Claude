//! `beskar lanes`. `beskar rules`, the old listing, is an alias of it.
use crate::lane::loader;
use crate::lane::model::{Lane, LaneSet, TargetKind};
use crate::{tools, ui};
use std::path::Path;

const USAGE: &str = "usage: beskar lanes [--tag <tag>] [--check <file.toml>]";

/// `beskar lanes [--tag t] [--check file]`: list the lane set (built-ins plus
/// `~/.config/beskar/lanes.d/*.toml`) with risk, modes, target and tool availability, or validate
/// one lane file on its own.
pub fn run(args: &[String]) -> i32 {
    let mut tag: Option<String> = None;
    let mut check: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--tag" => match it.next() {
                Some(t) => tag = Some(t.clone()),
                None => return usage(),
            },
            "--check" => match it.next() {
                Some(f) => check = Some(f.clone()),
                None => return usage(),
            },
            "-h" | "--help" => {
                println!("  {}", USAGE);
                return 0;
            }
            _ => return usage(),
        }
    }
    if let Some(file) = check {
        return check_file(Path::new(&file));
    }
    let dir = loader::default_lanes_d();
    let set = match loader::load(&dir) {
        Ok(s) => s,
        Err(e) => {
            ui::fail(&e.to_string());
            return 1;
        }
    };
    for line in listing(&set, tag.as_deref(), &|tool| tools::find(tool).is_some()) {
        println!("{}", line);
    }
    0
}

fn usage() -> i32 {
    ui::fail(USAGE);
    2
}

/// `--check`: parse and validate one file on its own (exit 0 when valid).
pub fn check_file(path: &Path) -> i32 {
    let src = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            ui::fail(&format!("{}: {}", path.display(), e));
            return 1;
        }
    };
    match loader::load_str(&src) {
        Ok(set) => {
            ui::win(&format!("{}: {} lane(s) valid", path.display(), set.len()));
            0
        }
        Err(e) => {
            ui::fail(&format!("{}: {}", path.display(), e));
            1
        }
    }
}

fn target(t: &TargetKind) -> String {
    match t {
        TargetKind::Host => "host".into(),
        TargetKind::WebRoot => "web_root".into(),
        TargetKind::Name => "name".into(),
        TargetKind::Dns => "dns".into(),
        TargetKind::Bound(b) => format!("bound:{}", b),
        TargetKind::None => "none".into(),
    }
}

fn modes(l: &Lane) -> &'static str {
    match (l.modes.loud, l.modes.stealth) {
        (true, true) => "loud,stealth",
        (true, false) => "loud",
        (false, true) => "stealth",
        (false, false) => "-",
    }
}

/// The listing lines (header, one per lane, footer). `have` says whether a tool is installed.
pub fn listing(set: &LaneSet, tag: Option<&str>, have: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut out = vec![format!("  {:<24} {:<9} {:<13} {:<10} {:<16} why", ui::bold("lane"), "risk", "modes", "target", "tool")];
    let mut n = 0;
    for l in &set.lanes {
        if tag.is_some_and(|t| !l.tags.iter().any(|x| x == t)) {
            continue;
        }
        n += 1;
        let risk: &'static str = l.risk.into();
        let risk = match l.risk {
            crate::lane::model::Risk::Safe => ui::green(risk),
            crate::lane::model::Risk::Noisy => ui::orange(risk),
            crate::lane::model::Risk::Intrusive => ui::red(risk),
        };
        let tool = if l.internal {
            ui::dim("(internal)")
        } else {
            let mark = if have(&l.tool) { ui::green("✓") } else { ui::red("✗") };
            format!("{} {}", mark, l.tool)
        };
        let mut flags = Vec::new();
        if l.evidence {
            flags.push("evidence");
        }
        if l.needs_root {
            flags.push("root");
        }
        if l.needs_name_resolution {
            flags.push("resolves names");
        }
        let why = if flags.is_empty() { l.why.clone() } else { format!("{} [{}]", l.why, flags.join(", ")) };
        out.push(format!("  {:<24} {:<9} {:<13} {:<10} {:<16} {}", l.id, risk, modes(l), target(&l.target), tool, ui::dim(&ui::trunc(&why, 60))));
    }
    out.push(format!("  {} lanes loaded", n));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO: &str = r#"
[[lane]]
id = "smb-e4l"
why = "enum4linux-ng"
tags = ["smb"]
when = { fact = "service", attrs = [{ attr = "canon", eq = "smb" }] }
modes = ["loud"]
risk = "noisy"
tool = "enum4linux-ng"
cmd = ["enum4linux-ng", "-A", "-oJ", "{out}", "{host}"]
parser = "enum4linux_json"

[[lane]]
id = "llm-suggest"
why = "ask the LLM about an unmatched service"
when = { fact = "unmatched" }
modes = ["loud"]
target = "none"
egress = "llm"
internal = true
"#;

    #[test]
    fn listing_filters_by_tag_and_marks_tools() {
        let set = loader::load_str(TWO).unwrap();
        let all = listing(&set, None, &|t| t == "enum4linux-ng");
        assert_eq!(all.len(), 4);
        assert!(all[1].contains("smb-e4l") && all[1].contains("loud") && all[1].contains("enum4linux-ng"));
        assert!(all[2].contains("llm-suggest") && all[2].contains("(internal)"));
        assert!(all[3].contains("2 lanes loaded"));
        let smb = listing(&set, Some("smb"), &|_| false);
        assert_eq!(smb.len(), 3);
        assert!(smb[2].contains("1 lanes loaded"));
    }

    #[test]
    fn check_validates_one_file() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good.toml");
        std::fs::write(&good, TWO).unwrap();
        assert_eq!(check_file(&good), 0);
        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, TWO.replace("enum4linux_json", "nope_json")).unwrap();
        assert_eq!(check_file(&bad), 1);
        assert_eq!(check_file(&dir.path().join("missing.toml")), 1);
        assert_eq!(run(&["--check".into()]), 2);
        assert_eq!(run(&["--bogus".into()]), 2);
    }
}

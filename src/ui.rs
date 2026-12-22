use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

static COLOR: OnceLock<bool> = OnceLock::new();

pub fn color() -> bool {
    *COLOR.get_or_init(|| io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none())
}
pub fn is_tty() -> bool {
    io::stdout().is_terminal()
}
fn paint(code: &str, s: &str) -> String {
    if color() {
        format!("\x1b[{}m{}\x1b[0m", code, s)
    } else {
        s.to_string()
    }
}
pub fn steel(s: &str) -> String { paint("38;5;110", s) }
pub fn gold(s: &str) -> String { paint("1;38;5;179", s) }
pub fn red(s: &str) -> String { paint("38;5;167", s) }
pub fn green(s: &str) -> String { paint("38;5;78", s) }
pub fn orange(s: &str) -> String { paint("38;5;208", s) }
pub fn dim(s: &str) -> String { paint("2", s) }
pub fn bold(s: &str) -> String { paint("1", s) }

pub fn pick<'a>(opts: &[&'a str]) -> &'a str {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) as usize;
    opts[(n / 7) % opts.len()]
}

pub fn banner() {
    let art = [
        "██████╗ ███████╗███████╗██╗  ██╗ █████╗ ██████╗ ",
        "██╔══██╗██╔════╝██╔════╝██║ ██╔╝██╔══██╗██╔══██╗",
        "██████╔╝█████╗  ███████╗█████╔╝ ███████║██████╔╝",
        "██╔══██╗██╔══╝  ╚════██║██╔═██╗ ██╔══██║██╔══██╗",
        "██████╔╝███████╗███████║██║  ██╗██║  ██║██║  ██║",
        "╚═════╝ ╚══════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝",
    ];
    let shades = ["38;5;244", "38;5;247", "38;5;250", "38;5;110", "38;5;179", "38;5;172"];
    println!();
    for (i, l) in art.iter().enumerate() {
        println!("  {}", paint(shades[i], l));
    }
    println!(
        "  {}",
        dim("recon forged in beskar  ·  it remembers")
    );
    println!();
}

pub fn phase(n: &str, title: &str, sub: &str) {
    println!();
    println!("  {} {}  {}", gold(&format!("╔═ PHASE {} ═╗", n)), bold(title), dim(sub));
    println!("  {}", steel(&"─".repeat(66)));
}

pub fn info(msg: &str) { println!("  {} {}", steel("›"), msg); }
pub fn win(msg: &str) { println!("  {} {}", gold("◆"), msg); }
pub fn meh(msg: &str) { println!("  {} {}", dim("·"), dim(msg)); }
pub fn warn(msg: &str) { println!("  {} {}", orange("⚠"), msg); }
pub fn fail(msg: &str) { eprintln!("  {} {}", red("✗"), msg); }

pub fn ask(question: &str) -> bool {
    if !io::stdin().is_terminal() {
        return false;
    }
    print!("  {} {} {} ", orange("?"), question, dim("[y/N]"));
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

pub fn ask_exact(question: &str, expect: &str) -> bool {
    if !io::stdin().is_terminal() {
        return false;
    }
    print!("  {} {} ", orange("?"), question);
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    line.trim().eq_ignore_ascii_case(expect)
}

pub fn spinner_frame(i: usize) -> &'static str {
    const F: [&str; 8] = ["⣾", "⣽", "⣻", "⢿", "⡿", "⣟", "⣯", "⣷"];
    F[i % F.len()]
}

pub fn fmt_ts(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02} {:02}:{:02}", y, m, d, secs / 3600, (secs % 3600) / 60)
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn trunc(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let t: String = s.chars().take(n.saturating_sub(1)).collect();
        format!("{}…", t)
    }
}

pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

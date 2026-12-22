//! The plain console of the blocking work outside a hunt's lanes: tool installs, self-heal and
//! `beskar doctor`. [`Out::quiet`] prints nothing and answers no, for installs inside a hunt or a
//! test: their progress lands only in `install.log`.
use crate::ui;
use std::sync::atomic::{AtomicBool, Ordering};

static CANCEL: AtomicBool = AtomicBool::new(false);

/// Ask every running install command to stop (Ctrl-C in `beskar doctor`).
pub fn cancel() {
    CANCEL.store(true, Ordering::SeqCst);
}

pub fn cancelled() -> bool {
    CANCEL.load(Ordering::SeqCst)
}

/// The glyph and colour of one log line (`event::plain` draws the same set for the hunt).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Info,
    Win,
    Meh,
    Warn,
    Fail,
    Hit,
    Intel,
    Neg,
    Lesson,
    Note,
    Skip,
    Fix,
    Next,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AskKind {
    /// fetch a missing tool (the only question the installer paths ask)
    Install,
}

#[derive(Clone, Debug)]
pub struct Ask {
    pub kind: AskKind,
    pub title: String,
    pub why: String,
    pub cmd: String,
    pub risk: String,
}

#[derive(Clone, Debug)]
pub enum Out {
    /// print to stdout; questions go to the terminal when there is one
    Plain,
    /// print nothing, answer every question "no"
    Quiet,
}

impl Out {
    pub fn plain() -> Out {
        Out::Plain
    }

    pub fn quiet() -> Out {
        Out::Quiet
    }

    pub fn cancelled(&self) -> bool {
        cancelled()
    }

    pub fn log(&self, kind: Kind, depth: u8, text: &str) {
        if let Out::Plain = self {
            let pre = if depth > 0 { format!("  {}   ", ui::gold("┃")) } else { "  ".to_string() };
            let (glyph, body) = match kind {
                Kind::Info => (ui::steel("›"), text.to_string()),
                Kind::Win => (ui::gold("◆"), text.to_string()),
                Kind::Hit => (ui::gold("◆"), ui::gold(text)),
                Kind::Meh => (ui::dim("·"), ui::dim(text)),
                Kind::Warn => (ui::orange("⚠"), text.to_string()),
                Kind::Fail => (ui::red("✗"), ui::red(text)),
                Kind::Intel => (ui::steel("●"), ui::steel(text)),
                Kind::Neg => (ui::dim("○"), ui::dim(text)),
                Kind::Lesson => (ui::orange("↯"), ui::orange(text)),
                Kind::Note => (ui::orange("✎"), ui::orange(text)),
                Kind::Skip => (ui::dim("↺"), ui::dim(text)),
                Kind::Fix => (ui::green("✚"), ui::green(text)),
                Kind::Next => (ui::steel("➜"), ui::steel(text)),
            };
            println!("{}{} {}", pre, glyph, body);
        }
    }

    /// A command started (the spinner line is drawn by [`Out::tick`]).
    pub fn run_start(&self, _label: &str) {}

    /// Clear the spinner line.
    pub fn run_end(&self) {
        if let Out::Plain = self {
            if ui::is_tty() {
                use std::io::Write;
                print!("\r\x1b[2K");
                let _ = std::io::stdout().flush();
            }
        }
    }

    pub fn tick(&self, label: &str, secs: u64, frame: usize) {
        if let Out::Plain = self {
            if ui::is_tty() {
                use std::io::Write;
                print!("\r\x1b[2K  {} {} {}", ui::gold(ui::spinner_frame(frame)), ui::dim(label), ui::dim(&format!("{}s", secs)));
                let _ = std::io::stdout().flush();
            }
        }
    }

    /// Ask the operator; `false` when nobody can answer (no terminal, [`Out::quiet`], cancelled).
    pub fn ask(&self, a: Ask) -> bool {
        if cancelled() {
            return false;
        }
        match self {
            Out::Quiet => false,
            Out::Plain => {
                let pre = format!("  {}   ", ui::gold("┃"));
                match a.kind {
                    AskKind::Install => {
                        println!("{}{} {}", pre, ui::dim("$"), ui::dim(&a.cmd));
                        ui::ask(&format!("{}?", a.title))
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_never_says_yes() {
        let a = Ask { kind: AskKind::Install, title: "fetch `x`".into(), why: "w".into(), cmd: "apt-get install x".into(), risk: "safe".into() };
        assert!(!Out::quiet().ask(a));
        Out::quiet().log(Kind::Fail, 1, "nothing is printed");
    }
}

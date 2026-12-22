//! Keymaps: actions bound to crokey key combinations from TOML, with the help overlay generated from
//! the same map. The defaults are `DEFAULT_TOML`; a user file (`~/.config/beskar/keys.toml`)
//! replaces the keys of the actions it names.
use crokey::KeyCombination;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;
use strum::IntoEnumIterator;

/// Everything a key can ask for outside a modal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumString, strum::IntoStaticStr, strum::EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum Action {
    Up,
    Down,
    PageUp,
    PageDown,
    Top,
    Bottom,
    Left,
    Right,
    NextPane,
    PrevPane,
    Open,
    Back,
    Approve,
    Decline,
    Evidence,
    ApproveAllNoisy,
    Cancel,
    Graph,
    NetMap,
    Filter,
    Help,
    Settings,
    Mouse,
    Rain,
    ReloadScope,
    Finish,
    Quit,
    Interrupt,
    LaneLog,
    Dossier,
    Facts,
    Perf,
    PrevPage,
    NextPage,
}

impl Action {
    /// The help label (also the key-hint label).
    pub fn label(self) -> &'static str {
        use Action::*;
        match self {
            Up => "move up",
            Down => "move down",
            PageUp => "page up",
            PageDown => "page down",
            Top => "first",
            Bottom => "last",
            Left => "previous",
            Right => "next",
            NextPane => "next pane",
            PrevPane => "previous pane",
            Open => "open",
            Back => "back / close",
            Approve => "approve the selected row",
            Decline => "decline the selected row",
            Evidence => "evidence of the selection",
            ApproveAllNoisy => "approve all noisy lanes",
            Cancel => "cancel the selected lane",
            Graph => "chase graph",
            NetMap => "network map",
            Filter => "filter lanes by state",
            Help => "help",
            Settings => "settings",
            Mouse => "mouse on / off",
            Rain => "data rain behind findings",
            ReloadScope => "reload scope",
            Finish => "finish now: write outputs",
            Quit => "quit",
            Interrupt => "stop the hunt",
            LaneLog => "everything we tried",
            Dossier => "host dossiers",
            Facts => "facts tree",
            Perf => "frame stats",
            PrevPage => "previous page",
            NextPage => "next page",
        }
    }

    /// The help section.
    pub fn group(self) -> &'static str {
        use Action::*;
        match self {
            Up | Down | PageUp | PageDown | Top | Bottom | Left | Right | NextPane | PrevPane | Open | Back | PrevPage | NextPage => "MOVE",
            Approve | Decline | Evidence | ApproveAllNoisy | Cancel | ReloadScope | Finish | Quit | Interrupt => "HUNT",
            _ => "VIEW",
        }
    }
}

/// The default bindings (crokey syntax: `ctrl-c`, `shift-n`, `f12`, `pageup`, ...). `i`, `,`, `R` and
/// `y` are reserved for follow-up screens: never bind them here.
pub const DEFAULT_TOML: &str = r#"# beskar TUI keys. Copy to ~/.config/beskar/keys.toml and change any action's keys.
up = ["up", "k"]
down = ["down", "j"]
page_up = ["pageup"]
page_down = ["pagedown"]
top = ["home"]
bottom = ["end"]
left = ["left", "h"]
right = ["right", "l"]
next_pane = ["tab"]
prev_pane = ["backtab"]
open = ["enter"]
back = ["esc"]
approve = ["a"]
decline = ["d"]
evidence = ["e"]
approve_all_noisy = ["shift-n"]
cancel = ["c"]
graph = ["g"]
net_map = ["shift-m"]
filter = ["/"]
help = ["?"]
settings = ["s"]
mouse = ["m"]
rain = ["r"]
reload_scope = ["ctrl-r"]
finish = ["shift-f"]
quit = ["q"]
interrupt = ["ctrl-c"]
lane_log = ["shift-l"]
dossier = ["o"]
facts = ["t"]
perf = ["f12"]
prev_page = ["["]
next_page = ["]"]
"#;

#[derive(Clone, Debug)]
pub struct Keymap {
    map: HashMap<KeyCombination, Action>,
    keys: Vec<(Action, Vec<KeyCombination>)>,
}

impl Default for Keymap {
    fn default() -> Keymap {
        Keymap::from_toml(DEFAULT_TOML).expect("the default keymap parses")
    }
}

impl Keymap {
    /// Bindings from TOML (`action = ["key", …]`), on top of nothing.
    pub fn from_toml(s: &str) -> Result<Keymap, String> {
        let mut km = Keymap { map: HashMap::new(), keys: Vec::new() };
        km.merge(s)?;
        Ok(km)
    }

    /// Replace the keys of every action `s` names.
    pub fn merge(&mut self, s: &str) -> Result<(), String> {
        let table: toml::Table = toml::from_str(s).map_err(|e| format!("keys.toml: {}", e))?;
        for (name, v) in table {
            let action = Action::from_str(&name).map_err(|_| format!("keys.toml: unknown action {:?}", name))?;
            let list = v.as_array().ok_or_else(|| format!("keys.toml: {} must be a list of keys", name))?;
            let mut combos = Vec::new();
            for k in list {
                let k = k.as_str().ok_or_else(|| format!("keys.toml: {} must be a list of strings", name))?;
                combos.push(crokey::parse(k).map_err(|e| format!("keys.toml: {}", e))?);
            }
            self.map.retain(|_, a| *a != action);
            for c in &combos {
                self.map.insert(*c, action);
            }
            self.keys.retain(|(a, _)| *a != action);
            self.keys.push((action, combos));
        }
        Ok(())
    }

    /// The defaults plus the user's file; a broken file keeps the defaults and reports why.
    pub fn load(path: Option<&Path>) -> (Keymap, Option<String>) {
        let mut km = Keymap::default();
        let Some(path) = path else { return (km, None) };
        match std::fs::read_to_string(path) {
            Ok(s) => match km.merge(&s) {
                Ok(()) => (km, None),
                Err(e) => (Keymap::default(), Some(e)),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (km, None),
            Err(e) => (km, Some(format!("{}: {}", path.display(), e))),
        }
    }

    /// The action bound to a key press. Shifted punctuation (`?` arrives as shift-`?` on some
    /// terminals) also matches its unshifted binding.
    pub fn action(&self, key: KeyEvent) -> Option<Action> {
        let combo = KeyCombination::from(key);
        if let Some(a) = self.map.get(&combo) {
            return Some(*a);
        }
        if let KeyCode::Char(c) = key.code {
            if !c.is_ascii_alphabetic() && key.modifiers.contains(KeyModifiers::SHIFT) {
                let bare = KeyCombination::from(KeyEvent::new(key.code, key.modifiers - KeyModifiers::SHIFT));
                return self.map.get(&bare).copied();
            }
        }
        None
    }

    /// The keys of an action, formatted for hints and help (`↑ k`).
    pub fn keys_for(&self, a: Action) -> String {
        self.keys.iter().find(|(x, _)| *x == a).map(|(_, ks)| ks.iter().map(|k| fmt_key(*k)).collect::<Vec<_>>().join(" ")).unwrap_or_default()
    }

    /// The first key of an action (for key hints).
    pub fn key(&self, a: Action) -> String {
        self.keys.iter().find(|(x, _)| *x == a).and_then(|(_, ks)| ks.first().copied()).map(fmt_key).unwrap_or_default()
    }

    /// The help overlay's rows, generated from the bindings: (group, keys, label), in action order.
    pub fn help(&self) -> Vec<(&'static str, String, &'static str)> {
        let mut rows: Vec<(&'static str, String, &'static str)> = Action::iter()
            .filter_map(|a| {
                let k = self.keys_for(a);
                (!k.is_empty()).then(|| (a.group(), k, a.label()))
            })
            .collect();
        let rank = |g: &str| ["MOVE", "HUNT", "VIEW"].iter().position(|x| *x == g).unwrap_or(3);
        rows.sort_by_key(|r| rank(r.0));
        rows
    }
}

/// A key combination as the hints show it.
pub fn fmt_key(k: KeyCombination) -> String {
    let mut s = String::new();
    if k.modifiers.contains(KeyModifiers::CONTROL) {
        s.push_str("ctrl-");
    }
    if k.modifiers.contains(KeyModifiers::ALT) {
        s.push_str("alt-");
    }
    let code = match k.codes {
        crokey::OneToThree::One(c) => c,
        crokey::OneToThree::Two(c, _) | crokey::OneToThree::Three(c, _, _) => c,
    };
    let name = match code {
        KeyCode::Up => "↑".to_string(),
        KeyCode::Down => "↓".to_string(),
        KeyCode::Left => "←".to_string(),
        KeyCode::Right => "→".to_string(),
        KeyCode::Enter => "⏎".to_string(),
        KeyCode::Esc => "esc".to_string(),
        KeyCode::Tab => "tab".to_string(),
        KeyCode::BackTab => "shift-tab".to_string(),
        KeyCode::PageUp => "pgup".to_string(),
        KeyCode::PageDown => "pgdn".to_string(),
        KeyCode::Home => "home".to_string(),
        KeyCode::End => "end".to_string(),
        KeyCode::F(n) => format!("F{}", n),
        KeyCode::Char(' ') => "space".to_string(),
        KeyCode::Char(c) => c.to_string(),
        other => format!("{:?}", other).to_lowercase(),
    };
    s.push_str(&name);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(code: KeyCode, m: KeyModifiers) -> KeyEvent {
        KeyEvent::new(code, m)
    }

    #[test]
    fn defaults_cover_every_action_and_parse() {
        let km = Keymap::default();
        for a in Action::iter() {
            assert!(!km.keys_for(a).is_empty(), "{:?} has no key", a);
        }
        assert_eq!(km.action(press(KeyCode::Char('a'), KeyModifiers::NONE)), Some(Action::Approve));
        assert_eq!(km.action(press(KeyCode::Char('N'), KeyModifiers::SHIFT)), Some(Action::ApproveAllNoisy));
        assert_eq!(km.action(press(KeyCode::Char('n'), KeyModifiers::NONE)), None, "lowercase n is not the bulk approval");
        assert_eq!(km.action(press(KeyCode::Char('?'), KeyModifiers::SHIFT)), Some(Action::Help));
        assert_eq!(km.action(press(KeyCode::Char('?'), KeyModifiers::NONE)), Some(Action::Help));
        assert_eq!(km.action(press(KeyCode::Char('c'), KeyModifiers::CONTROL)), Some(Action::Interrupt));
        assert_eq!(km.action(press(KeyCode::BackTab, KeyModifiers::SHIFT)), Some(Action::PrevPane));
        assert_eq!(km.action(press(KeyCode::F(12), KeyModifiers::NONE)), Some(Action::Perf));
        assert_eq!(km.keys_for(Action::Up), "↑ k");
    }

    #[test]
    fn the_follow_up_keys_stay_free() {
        let km = Keymap::default();
        for (code, m) in [(KeyCode::Char('i'), KeyModifiers::NONE), (KeyCode::Char(','), KeyModifiers::NONE), (KeyCode::Char('R'), KeyModifiers::SHIFT), (KeyCode::Char('y'), KeyModifiers::NONE)] {
            assert_eq!(km.action(press(code, m)), None, "{:?} is reserved", code);
        }
        assert_eq!(km.action(press(KeyCode::Char('r'), KeyModifiers::CONTROL)), Some(Action::ReloadScope));
    }

    #[test]
    fn a_user_file_replaces_the_keys_it_names() {
        let mut km = Keymap::default();
        km.merge("approve = [\"x\"]\n").unwrap();
        assert_eq!(km.action(press(KeyCode::Char('x'), KeyModifiers::NONE)), Some(Action::Approve));
        assert_eq!(km.action(press(KeyCode::Char('a'), KeyModifiers::NONE)), None);
        assert!(km.merge("launch = [\"x\"]").is_err());
        assert!(km.merge("quit = [\"ctrl-shift-nope\"]").is_err());
        let help = km.help();
        assert!(help.iter().any(|(g, k, l)| *g == "HUNT" && k == "x" && l.starts_with("approve the")));
        let groups: Vec<&str> = help.iter().map(|r| r.0).collect();
        let mut dedup = groups.clone();
        dedup.dedup();
        assert_eq!(dedup, vec!["MOVE", "HUNT", "VIEW"], "each group once");
    }
}

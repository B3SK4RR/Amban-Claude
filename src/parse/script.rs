//! Code that reads as a host name: `e.target`, `target.id`, `this.state.name`. Every word after the dot is a
//! real domain ending, so a list of endings doesn't tell them apart. The words here come from counting
//! `a.b` in 5,754 scripts of common libraries.

/// Endings that are property names nearly always. A two-label name with one is code.
const PROPERTIES: &[&str] = &[
    "call", "map", "name", "link", "search", "bar", "date", "select", "open", "play", "now", "style", "video", "menu", "zip", "off", "live", "events", "host", "space", "zero", "fail", "cancel",
    "watch", "author", "page", "data", "download", "report", "support", "prof", "total", "active", "show", "global", "group", "limited", "business", "target", "next", "read", "property", "properties",
    "parts", "directory", "compare", "save", "observer", "origins", "tab", "stream", "channel", "delivery",
];

/// Endings that are property names after a word from [`WORDS`], and domains otherwise.
const ENDINGS: &[&str] = &[
    "id", "is", "in", "at", "to", "as", "do", "so", "no", "it", "my", "me", "st", "ms", "pm", "am", "pa", "ps", "ai", "sh", "cx", "cy", "gt", "lt", "re", "ne", "ge", "by", "md", "th", "td", "tr",
    "py", "info", "top", "run", "int", "new", "build", "dev", "app", "click", "rest", "store", "red", "green", "blue", "black", "center", "family", "email", "post", "media", "delta", "storage",
    "tools", "final", "windows", "codes", "box", "one", "secure", "shell", "help", "zone", "bot", "free", "work", "seek", "day", "jobs", "circle", "pin", "safe", "win", "gap", "auto", "network",
    "world", "case", "web", "site", "fit", "fun", "plus", "place", "computer", "direct", "press", "camera", "contact", "camp", "cool", "best", "log", "room", "rooms", "city", "country", "phone",
    "photos", "pictures", "gallery", "cards", "chat", "exposed", "express", "tips", "today", "review", "reviews", "social", "software", "solutions", "systems", "services", "team", "training", "wiki",
    "works", "bid", "buy", "cash", "credit", "sale", "shop",
];

/// What code calls its things.
const WORDS: &[&str] = &[
    "this", "self", "that", "window", "document", "location", "navigator", "history", "screen", "globalthis", "prototype", "constructor", "module", "exports", "hasownproperty", "object", "array",
    "string", "number", "boolean", "symbol", "math", "json", "date", "promise", "console", "reflect", "proxy", "performance", "event", "evt", "ev", "target", "currenttarget", "detail", "node",
    "nodes", "elem", "element", "elements", "el", "elt", "item", "items", "entry", "entries", "row", "rows", "cell", "column", "col", "child", "children", "parent", "sibling", "root", "tree", "leaf",
    "options", "option", "opts", "opt", "settings", "config", "cfg", "context", "ctx", "state", "props", "prop", "params", "param", "args", "arg", "attrs", "attr", "attribute", "attributes", "value",
    "values", "val", "key", "keys", "index", "idx", "data", "result", "results", "res", "response", "resp", "request", "req", "xhr", "ajax", "error", "err", "message", "msg", "input", "output",
    "form", "field", "fields", "button", "btn", "label", "style", "styles", "rect", "range", "path", "block", "frame", "route", "router", "log", "record", "obj", "parser", "parsed", "token", "tokens",
    "scope", "segment", "chunk", "buffer", "stream", "reader", "writer", "callback", "cb", "fn", "func", "handler", "handlers", "listener", "instance", "type", "types", "current", "previous",
    "section", "part", "parts", "match", "matches", "pattern", "position", "pos", "offset", "size", "selected", "selection", "selector", "method", "url", "slice", "file", "files", "user", "session",
    "component", "vnode", "ref", "refs", "store", "action", "actions", "payload", "query", "body", "header", "headers", "tmp", "temp", "arr", "str", "num", "len", "list", "node_modules", "jquery",
    "angular", "react", "vue", "htmx", "moment", "lodash", "axios", "process", "image", "img", "layer", "cursor", "edge", "vertex", "point", "points", "start", "end", "left", "right", "source",
    "dest", "scheme", "model", "view", "seat", "seats", "modal", "dialog", "popup", "tooltip", "dropdown", "menu", "tab", "tabs", "panel", "table", "map", "set", "video", "audio", "canvas", "track",
    "page", "pages",
];

/// A one-letter domain is a real one only under these.
const SHORT_NAMES: &[&str] = &["com", "net", "org", "co", "io", "gov", "edu", "htb", "lab", "thm", "vl", "local", "lan", "corp", "internal"];

fn labels(name: &str) -> Vec<String> {
    name.trim_end_matches('.').split('.').map(|l| l.to_ascii_lowercase()).collect()
}

fn thing(label: &str) -> bool {
    label.len() == 1 || WORDS.contains(&label)
}

/// Code whatever stands around it: `e.target`, `target.id`, `this.state.name`, `t.item.id`.
pub(super) fn is_code(name: &str) -> bool {
    let l = labels(name);
    let l: Vec<&str> = l.iter().map(String::as_str).collect();
    let property = |e: &str| PROPERTIES.contains(&e) || ENDINGS.contains(&e);
    match l.as_slice() {
        [] | [_] => false,
        [first, last] if first.len() == 1 => !SHORT_NAMES.contains(last),
        [first, last] => WORDS.contains(first) && property(last),
        // `a.box.id` is a host, `a.item.id` isn't: the label before the ending decides, or `this` in front
        [first, .., owner, last] => property(last) && (thing(owner) || matches!(*first, "this" | "self" | "window" | "document" | "object") || PROPERTIES.contains(last) && l[..l.len() - 1].iter().any(|x| x.len() == 1)),
    }
}

/// For a name without its surroundings, out of a page that has scripts: `foo.call` counts as code too.
pub(super) fn looks_like_code(name: &str) -> bool {
    let l = labels(name);
    is_code(name) || l.len() == 2 && PROPERTIES.contains(&l[1].as_str())
}

/// Files that are code: a bare `a.b` in them is never a host.
pub(super) fn is_script(file: &str) -> bool {
    let ext = file.rsplit('.').next().unwrap_or_default().to_ascii_lowercase();
    matches!(ext.as_str(), "js" | "mjs" | "cjs" | "ts" | "jsx" | "tsx" | "vue" | "map")
}

/// Does `line[at..end]` stand where a host name can stand? In a script that's a URL, a string or a comment.
/// Anywhere else `server.port = 80` is a setting.
pub(super) fn is_host_here(line: &str, at: usize, end: usize, script: bool) -> bool {
    let (Some(before), Some(name), Some(rest)) = (line.get(..at), line.get(at..end), line.get(end..)) else { return false };
    if before.ends_with("//") {
        return true;
    }
    if is_code(name) {
        return false;
    }
    if script {
        let quoted = before.ends_with(['"', '\'', '`', '@']) || before.ends_with("*.");
        let comment = line.len() < 400 && {
            let t = before.trim_start();
            t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') || t.contains(" // ")
        };
        return (quoted || comment) && !looks_like_code(name);
    }
    let r = rest.trim_start();
    let setting = r.starts_with('=') || r.strip_prefix(':').is_some_and(|x| !x.starts_with(|c: char| c.is_ascii_digit()));
    let last = name.rsplit('.').next().unwrap_or_default().to_ascii_lowercase();
    !(setting && (PROPERTIES.contains(&last.as_str()) || ENDINGS.contains(&last.as_str())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_not_a_name() {
        for n in ["n.call", "js.map", "hasownproperty.call", "e.id", "t.is", "window.location.search", "object.prototype.hasownproperty.call", "e.target", "target.id", "event.target", "e.target.id", "this.state.name", "t.item.id", "r.data", "i.next", "node.top", "options.data", "E.Target"] {
            assert!(looks_like_code(n), "{}", n);
        }
        for n in ["x.com", "t.co", "www.box.htb", "a.box.htb", "intranet.corp.local", "forge.lab", "shop.example.name", "cdn.jsdelivr.net", "example.id", "box.htb", "a.example.id", "store.example.com", "data.gov", "target.com", "user.box.htb", "api.client.dev", "client.info"] {
            assert!(!looks_like_code(n), "{}", n);
        }
    }

    fn here(line: &str, name: &str, script: bool) -> bool {
        let at = line.find(name).unwrap();
        is_host_here(line, at, at + name.len(), script)
    }

    #[test]
    fn what_stands_around_a_name_decides() {
        for (l, n) in [
            ("fetch(\"https://e.target/x\")", "e.target"),
            ("const H = 'dev.client.com';", "dev.client.com"),
            ("  // moved to api.client.dev", "api.client.dev"),
            (" * see wiki.box.htb for the rest", "wiki.box.htb"),
            ("ws = `wss://ws.box.htb/x`", "ws.box.htb"),
        ] {
            assert!(here(l, n, true), "{}", l);
        }
        for (l, n) in [("if(e.target.id==\"x\"){}", "e.target"), ("var t=client.info,n=box.local;", "client.info"), ("var t=client.info,n=box.local;", "box.local"), ("/x/.test(a)||regex.test(b)", "regex.test"), ("$(\"li.active\")", "li.active")] {
            assert!(!here(l, n, true), "{}", l);
        }
        assert!(here("the new site is acme.group, ask Bo", "acme.group", false));
        assert!(here("www.client.com: 10.0.0.1", "www.client.com", false));
        assert!(here("proxy to app.client.dev:8080", "app.client.dev", false));
        assert!(!here("spring.mail.host=smtp.box.htb", "spring.mail.host", false));
        assert!(!here("user.id = 4", "user.id", false));
    }
}

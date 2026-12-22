//! Accepts `10.0.0.5`, `example.com`, `https://www.example.com:8443/path`, `user@host`, `[::1]:80`.
#[derive(Debug, Clone, Default)]
pub struct Target {
    pub host: String,
    pub hint_port: Option<u16>,
    /// The URL scheme, lowercased, when the target was given as a URL.
    #[allow(dead_code, reason = "parsed and tested, but no caller reads it yet")]
    pub scheme: Option<String>,
}

pub fn parse(input: &str) -> Result<Target, String> {
    let mut s = input.trim().to_string();
    let mut scheme = None;
    if let Some((sch, rest)) = s.split_once("://") {
        if !matches!(sch.to_lowercase().as_str(), "http" | "https" | "ftp" | "ssh" | "smb" | "tcp") {
            return Err(format!("unsupported scheme `{}`", sch));
        }
        scheme = Some(sch.to_lowercase());
        s = rest.to_string();
    }
    if scheme.is_none() {
        if let Some((_, tail)) = s.split_once('/') {
            if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) {
                return Err("one host at a time, no CIDR ranges".into());
            }
        }
    }
    if let Some(i) = s.find(['/', '?', '#']) {
        s.truncate(i);
    }
    if let Some((_, h)) = s.rsplit_once('@') {
        s = h.to_string();
    }
    let mut port = None;
    if let Some(rest) = s.strip_prefix('[') {
        // [v6]:port
        let (h, tail) = rest.split_once(']').ok_or("unterminated [ in address")?;
        if let Some(p) = tail.strip_prefix(':') {
            port = p.parse::<u16>().ok();
        }
        s = h.to_string();
    } else if s.matches(':').count() == 1 {
        let (h, p) = s.split_once(':').unwrap();
        port = Some(p.parse::<u16>().map_err(|_| format!("bad port `{}`", p))?);
        s = h.to_string();
    }
    let s = s.trim_end_matches('.').to_string();
    if s.is_empty() || s.len() > 253 || s.starts_with('-') || !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_')) {
        return Err(format!("`{}` doesn't look like a single host", input));
    }
    if port.is_none() {
        port = match scheme.as_deref() {
            Some("http") => Some(80),
            Some("https") => Some(443),
            Some("ftp") => Some(21),
            Some("ssh") => Some(22),
            Some("smb") => Some(445),
            _ => None,
        };
    }
    Ok(Target { host: s, hint_port: port, scheme })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn urls() {
        let t = parse("https://www.example.com/a/b?x=1").unwrap();
        assert_eq!((t.host.as_str(), t.hint_port, t.scheme.as_deref()), ("www.example.com", Some(443), Some("https")));
        let t = parse("http://user@10.0.0.5:8080/x").unwrap();
        assert_eq!((t.host.as_str(), t.hint_port, t.scheme.as_deref()), ("10.0.0.5", Some(8080), Some("http")));
        let t = parse("10.1.2.3").unwrap();
        assert_eq!((t.host.as_str(), t.hint_port, t.scheme.as_deref()), ("10.1.2.3", None, None));
        assert!(parse("10.0.0.0/24").is_err());
        assert!(parse("bad;host").is_err());
        assert!(parse("-oN").is_err());
        let t = parse("[::1]:8443").unwrap();
        assert_eq!((t.host.as_str(), t.hint_port), ("::1", Some(8443)));
    }
}

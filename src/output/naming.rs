//! Naming-convention inference from users with display names.
//!
//! - Built-in and machine accounts (`administrator`, `guest`, `krbtgt`, `…$`) say nothing about how
//!   people are named, so they are left out before anything is counted.
//! - Fewer than 3 users left: `None`.
//! - With 5 or more users whose display name has two words, each pattern is tested against the principal;
//!   the first pattern (in [`PATTERNS`] order) that matches at least 60 % wins, `confidence` = that share
//!   and `basis` = the number of two-word users.
//! - Otherwise (or when no pattern reaches 60 %) the principals are classed by shape only, with
//!   `confidence` at most 0.5.
use crate::fact::model::User;

/// `"naming_convention": { "pattern": "flast", "confidence": 0.8, "basis": 12 }`
#[derive(Clone, Debug, PartialEq)]
pub struct NamingConvention {
    /// first.last | flast | firstl | first | f.last | first_last | lastf, or a shape class
    /// (dotted | single_token | with_digits)
    pub pattern: String,
    pub confidence: f32,
    pub basis: u32,
}

/// The patterns, in tie-break order.
pub const PATTERNS: &[&str] = &["first.last", "flast", "firstl", "first", "f.last", "first_last", "lastf"];

/// Users needed before anything is inferred.
const MIN_USERS: usize = 3;
/// Two-word display names needed before patterns are tested.
const MIN_NAMED: usize = 5;
/// Share a pattern needs to win.
const WIN_SHARE: f32 = 0.6;

/// Accounts every Windows domain has; they carry no naming convention.
const BUILTIN: &[&str] = &["administrator", "guest", "krbtgt", "defaultaccount", "wdagutilityaccount"];

/// `None` with fewer than 3 users.
pub fn infer(users: &[User]) -> Option<NamingConvention> {
    let people: Vec<(String, Option<&str>)> = users.iter().filter_map(|u| principal(&u.principal).map(|p| (p, u.display_name.as_deref()))).collect();
    if people.len() < MIN_USERS {
        return None;
    }
    let named: Vec<(&str, String, String)> = people.iter().filter_map(|(p, d)| d.and_then(two_words).map(|(f, l)| (p.as_str(), f, l))).collect();
    if named.len() >= MIN_NAMED {
        let mut best: Option<(&str, usize)> = None;
        for pat in PATTERNS {
            let hits = named.iter().filter(|(p, f, l)| render(pat, f, l).as_deref() == Some(*p)).count();
            if best.is_none_or(|(_, b)| hits > b) {
                best = Some((pat, hits));
            }
        }
        if let Some((pat, hits)) = best {
            let share = hits as f32 / named.len() as f32;
            if share >= WIN_SHARE {
                return Some(NamingConvention { pattern: pat.to_string(), confidence: round2(share), basis: named.len() as u32 });
            }
        }
    }
    by_shape(people.iter().map(|(p, _)| p.as_str()))
}

/// The account part of a principal, lowercase: `CORP\jsmith` and `jsmith@corp.local` → `jsmith`.
/// `None` for built-in and machine accounts.
fn principal(raw: &str) -> Option<String> {
    let p = raw.trim();
    let p = p.rsplit('\\').next().unwrap_or(p);
    let p = p.split('@').next().unwrap_or(p).trim().to_lowercase();
    if p.is_empty() || p.ends_with('$') || BUILTIN.contains(&p.as_str()) {
        return None;
    }
    Some(p)
}

/// `("john", "smith")` from "John Smith" or "Smith, John"; letters and digits only, lowercase.
fn two_words(display: &str) -> Option<(String, String)> {
    let (first, last) = match display.split_once(',') {
        Some((last, first)) => (first, last),
        None => {
            let mut it = display.split_whitespace();
            let (f, l) = (it.next()?, it.next()?);
            if it.next().is_some() {
                return None;
            }
            (f, l)
        }
    };
    let word = |s: &str| -> Option<String> {
        if s.split_whitespace().count() != 1 {
            return None;
        }
        let w: String = s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect();
        (!w.is_empty()).then_some(w)
    };
    Some((word(first)?, word(last)?))
}

/// The principal a pattern predicts for a first and last name.
fn render(pattern: &str, first: &str, last: &str) -> Option<String> {
    let f = first.chars().next()?;
    let l = last.chars().next()?;
    Some(match pattern {
        "first.last" => format!("{}.{}", first, last),
        "flast" => format!("{}{}", f, last),
        "firstl" => format!("{}{}", first, l),
        "first" => first.to_string(),
        "f.last" => format!("{}.{}", f, last),
        "first_last" => format!("{}_{}", first, last),
        "lastf" => format!("{}{}", last, f),
        _ => return None,
    })
}

/// The shape class the most principals share: `with_digits` (any digit), `dotted` (a `.`), or
/// `single_token` (letters only). Principals of another shape (`svc_deploy`, `j-doe`) count in the
/// basis but vote for none. Confidence is half the winning share, so it never exceeds 0.5.
fn by_shape<'a>(principals: impl Iterator<Item = &'a str>) -> Option<NamingConvention> {
    let mut counts = [("with_digits", 0usize), ("dotted", 0), ("single_token", 0)];
    let mut total = 0usize;
    for p in principals {
        total += 1;
        let class = if p.chars().any(|c| c.is_ascii_digit()) {
            0
        } else if p.contains('.') {
            1
        } else if p.chars().all(char::is_alphabetic) {
            2
        } else {
            continue;
        };
        counts[class].1 += 1;
    }
    // the first class with the highest count wins ties
    let (name, n) = counts.iter().fold(("", 0usize), |best, &(name, n)| if n > best.1 { (name, n) } else { best });
    if n == 0 || total == 0 {
        return None;
    }
    Some(NamingConvention { pattern: name.to_string(), confidence: round2(n as f32 / total as f32 * 0.5), basis: total as u32 })
}

fn round2(x: f32) -> f32 {
    (x * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn user(principal: &str, display: Option<&str>) -> User {
        User { principal: principal.into(), domain: Some("corp.htb".into()), sources: BTreeSet::from(["ldap".to_string()]), display_name: display.map(Into::into) }
    }

    fn nc(pattern: &str, confidence: f32, basis: u32) -> Option<NamingConvention> {
        Some(NamingConvention { pattern: pattern.into(), confidence, basis })
    }

    #[test]
    fn fewer_than_three_users_is_none() {
        assert_eq!(infer(&[]), None);
        assert_eq!(infer(&[user("jsmith", Some("John Smith")), user("mlee", Some("Mary Lee"))]), None);
        // built-in and machine accounts don't count towards the three
        let builtin = [user("Administrator", None), user("Guest", None), user("krbtgt", None), user("DC01$", None), user("jsmith", None), user("mlee", None)];
        assert_eq!(infer(&builtin), None);
    }

    #[test]
    fn each_pattern_wins_on_its_own_users() {
        let people = [("John", "Smith"), ("Mary", "Lee"), ("Ahmed", "Khan"), ("Sofie", "Berg"), ("Lars", "Holm"), ("Anna", "Nyberg")];
        for pat in PATTERNS {
            let users: Vec<User> = people
                .iter()
                .map(|(f, l)| {
                    let p = render(pat, &f.to_lowercase(), &l.to_lowercase()).unwrap();
                    user(&p, Some(&format!("{} {}", f, l)))
                })
                .collect();
            assert_eq!(infer(&users), nc(pat, 1.0, 6), "{}", pat);
        }
    }

    #[test]
    fn sixty_percent_wins_and_less_falls_back_to_shape() {
        let mut users = vec![
            user("jsmith", Some("John Smith")),
            user("mlee", Some("Mary Lee")),
            user("akhan", Some("Ahmed Khan")),
            user("sofie.berg", Some("Sofie Berg")),
            user("lars", Some("Lars Holm")),
        ];
        // 3 of 5 = 60 % → flast
        assert_eq!(infer(&users), nc("flast", 0.6, 5));
        // 3 of 6 = 50 % → no pattern; shape: 4 single tokens of 6 → 0.33
        users.push(user("anna.n", Some("Anna Nyberg")));
        assert_eq!(infer(&users), nc("single_token", 0.33, 6));
    }

    #[test]
    fn display_name_forms_and_principal_forms() {
        let users = [
            user("CORP\\JSmith", Some("Smith, John")),
            user("mlee@corp.htb", Some("Mary  Lee")),
            user("akhan", Some("Ahmed Khan")),
            user("sberg", Some("Sofie Berg")),
            user("lholm", Some("Lars Holm (IT)")), // three words: not a two-word name
            user("aobrien", Some("Anna O'Brien")),
        ];
        assert_eq!(infer(&users), nc("flast", 1.0, 5));
    }

    #[test]
    fn shape_only_below_five_display_names() {
        // the lab's users: two display names, three principals
        let lab = [user("jdoe", Some("Jane Doe")), user("asmith", Some("Alan Smith")), user("svc_deploy", None)];
        assert_eq!(infer(&lab), nc("single_token", 0.33, 3));
        let dotted = [user("john.smith", None), user("mary.lee", None), user("ahmed.khan", None), user("backup", None)];
        assert_eq!(infer(&dotted), nc("dotted", 0.38, 4));
        let digits = [user("u1001", None), user("u1002", None), user("u1003", None)];
        assert_eq!(infer(&digits), nc("with_digits", 0.5, 3));
        // no principal has one of the three shapes
        let odd = [user("svc_a", None), user("svc_b", None), user("j-doe", None)];
        assert_eq!(infer(&odd), None);
        for case in [&lab[..], &dotted[..], &digits[..]] {
            assert!(infer(case).unwrap().confidence <= 0.5);
        }
    }
}

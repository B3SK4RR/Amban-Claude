//! `beskar diff <a> <b>`: what changed between two engagements, read from the store's views
//! (`v_hosts`, `v_services`, `v_credentials`, `v_access`). Migrated legacy engagements compare
//! like any other.
use crate::engagement::{self, Session};
use crate::ui;

pub fn run(args: &[String]) -> i32 {
    let [a, b] = args else {
        ui::fail("usage: beskar diff <engagement_a> <engagement_b>   (ids or labels, from `beskar engagements`)");
        return 2;
    };
    let Some(s) = Session::open_or_report() else { return 1 };
    let (a, b) = (a.clone(), b.clone());
    let read = s.read(move |c| {
        let (ea, eb) = match (engagement::resolve(c, &a), engagement::resolve(c, &b)) {
            (Ok(x), Ok(y)) => (x, y),
            (Err(e), _) | (_, Err(e)) => return Ok(Err(e)),
        };
        let d = engagement::diff(&engagement::facts_of(c, ea)?, &engagement::facts_of(c, eb)?);
        Ok(Ok(d.render(&engagement::name_of(c, ea)?, &engagement::name_of(c, eb)?)))
    });
    match read {
        Ok(Ok(text)) => {
            print!("{}", text);
            0
        }
        Ok(Err(e)) | Err(e) => {
            ui::fail(&e);
            1
        }
    }
}

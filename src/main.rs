//! `beskar`: dispatch only. Every subcommand body lives in `beskar::commands`.
use beskar::{cli, commands};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // these only print, so `| head` or a closed `less` may end them quietly
    if matches!(args.first().map(String::as_str), None | Some("help" | "--help" | "-h" | "show" | "history" | "engagements" | "diff" | "lessons" | "lanes" | "rules")) {
        beskar::sys::end_on_closed_pipe();
    }
    commands::use_the_users_home();
    if args.is_empty() || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
        cli::help();
        return;
    }
    let code = match args[0].as_str() {
        "version" | "--version" => {
            println!("beskar {}", VERSION);
            0
        }
        "show" => commands::show::run(&args[1..]),
        "history" => commands::history::run(),
        "engagements" => commands::engagements::run(),
        "diff" => commands::diff::run(&args[1..]),
        "lessons" => commands::lessons::run(),
        "teach" => commands::teach::run(&args[1..]),
        // `rules` is the old name of `lanes`
        "lanes" | "rules" => commands::lanes::run(&args[1..]),
        "doctor" | "tools" => commands::doctor::run(&args[1..]),
        "pane" => commands::pane::run(&args[1..]),
        "export" => commands::export::run(&args[1..]),
        "scope" => commands::scope::run(&args[1..]),
        "hosts" => commands::hosts::run(&args[1..]),
        "update" => commands::update::run(&args[1..]),
        "scan" | "hunt" => commands::hunt::run(&args[1..]),
        _ => commands::hunt::run(&args),
    };
    commands::restore_ownership_if_elevated();
    std::process::exit(code);
}

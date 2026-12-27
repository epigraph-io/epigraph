//! Argument parsing for the tools that take keys as arguments.
//!
//! clap's own messages quote what was typed, and what was typed in the wrong
//! place can be a key. These name the kind of error and the flag, never a value.

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{ArgMatches, Command, Parser};

/// `C::parse()` with a usage error that repeats nothing from the command line.
/// Help and version print as usual, and a usage error still exits with 2.
#[must_use]
pub fn parse_or_exit<C: Parser>() -> C {
    parse_with_matches_or_exit().0
}

/// [`parse_or_exit`], with the matches, which say where each value came from.
#[must_use]
pub fn parse_with_matches_or_exit<C: Parser>() -> (C, ArgMatches) {
    let parsed = C::command()
        .try_get_matches()
        .and_then(|matches| Ok((C::from_arg_matches(&matches)?, matches)));
    parsed.unwrap_or_else(|e| match e.kind() {
        ErrorKind::DisplayHelp
        | ErrorKind::DisplayVersion
        | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => e.exit(),
        _ => {
            eprintln!("{}", usage_error(&C::command(), &e));
            std::process::exit(e.exit_code())
        }
    })
}

/// The error's kind and the flags of `command` it is about.
fn usage_error(command: &Command, e: &clap::Error) -> String {
    let mut known = Vec::new();
    long_flags(command, &mut known);
    let mut about: Vec<&str> = Vec::new();
    for kind in [ContextKind::InvalidArg, ContextKind::PriorArg] {
        let named = match e.get(kind) {
            Some(ContextValue::String(s)) => std::slice::from_ref(s),
            Some(ContextValue::Strings(s)) => s.as_slice(),
            _ => &[],
        };
        for arg in named {
            // `--plan <PLAN>`: the flag alone, and only one this command has.
            let flag = arg.split([' ', '=']).next().unwrap_or_default();
            if known.iter().any(|k| k == flag) && !about.contains(&flag) {
                about.push(flag);
            }
        }
    }
    let what = e.kind().as_str().unwrap_or("the arguments are not valid");
    let about = if about.is_empty() {
        String::new()
    } else {
        format!(" ({})", about.join(", "))
    };
    format!(
        "{}: {what}{about}. What was typed is not repeated, because it may be a key. See --help",
        command.get_name()
    )
}

fn long_flags(command: &Command, into: &mut Vec<String>) {
    into.extend(
        command
            .get_arguments()
            .filter_map(clap::Arg::get_long)
            .map(|long| format!("--{long}")),
    );
    for sub in command.get_subcommands() {
        long_flags(sub, into);
    }
}

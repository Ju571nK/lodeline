//! Parse the command line so that a usage error never echoes an argument.
//!
//! clap quotes the offending value in most usage errors ("unexpected argument
//! 'X' found"). A token pasted into the wrong slot would land in a terminal or a
//! log. A usage error is replaced by a fixed message that names the command path
//! and keeps clap's error kind, so the exit code is clap's. Help, version and
//! missing-item errors, which name only the CLI's own options, stay as clap
//! prints them.

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use std::ffi::OsString;

pub fn parse<T: Parser>() -> T {
    match parse_from::<T, _>(std::env::args_os()) {
        Ok(parsed) => parsed,
        Err(e) => e.exit(),
    }
}

pub fn parse_from<T, I>(args: I) -> Result<T, clap::Error>
where
    T: Parser,
    I: IntoIterator,
    I::Item: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    T::try_parse_from(args.iter().cloned()).map_err(|e| guard::<T>(e, &args))
}

fn guard<T: CommandFactory>(e: clap::Error, args: &[OsString]) -> clap::Error {
    let echoes = e.use_stderr()
        && !matches!(
            e.kind(),
            ErrorKind::MissingRequiredArgument
                | ErrorKind::MissingSubcommand
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    if !echoes {
        return e;
    }
    let path = help_path(&T::command(), args);
    clap::Error::raw(
        e.kind(),
        format!(
            "{path}: invalid arguments (not echoed, they may hold a token). \
             Run `{path} --help`\n"
        ),
    )
}

fn help_path(root: &clap::Command, args: &[OsString]) -> String {
    let mut path = root.get_name().to_owned();
    let mut command = root;
    // An argument that is not a subcommand name (an option, its value, a stray
    // token) is skipped, never printed.
    for arg in args.iter().skip(1) {
        if !command.has_subcommands() {
            break;
        }
        if let Some(subcommand) = command.find_subcommand(arg) {
            path.push(' ');
            path.push_str(subcommand.get_name());
            command = subcommand;
        }
    }
    path
}

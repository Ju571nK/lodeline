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
    T::try_parse_from(args)
}

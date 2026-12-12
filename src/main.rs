use std::ffi::OsString;

use clap::Parser;
use enm::sys;
use tracing::trace;

#[derive(Debug, Parser)]
struct Cli {
    /// What to run on the Target machines.
    bootable: OsString,

    // Fun Fact: I originally wrote some validation for the interface
    // name, but then discovered that Linux is perfectly fine with
    // you naming your interface `🦀` or `2` (it takes precedence over
    // the interface at index 2). So we'll just accept anything and
    // pass it on through.
    // TODO: make this optional, somehow. maybe an interactive picker?
    /// The interface connected to the Target machines.
    #[arg(long, short)]
    interface: OsString,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();
    trace!(?cli);

    return sys::hello(&cli.interface).await;
}

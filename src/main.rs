//! `ethrex-bsc`: BNB Smart Chain execution and Parlia PoSA consensus client entrypoint.

#![recursion_limit = "256"]

use clap::Parser;
use ethrex_bsc::cli::{Cli, run_cli};
use tracing_subscriber::EnvFilter;

#[cfg(all(unix, feature = "jemalloc"))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let cli = Cli::parse();

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&cli.opts.log_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    run_cli(cli).await
}

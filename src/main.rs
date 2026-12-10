use anyhow::Result;
use clap::Parser;
use pp_tui::config::resolve_data_dir;
use pp_tui::tui::run_tui;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "pp",
    version,
    about = "Minimal, blazing-fast pure-Rust TUI client for 0xbow Privacy Pools v1 (Ethereum Mainnet)"
)]
struct Cli {
    /// Custom directory for encrypted vault.enc and public chain_cache.sqlite
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = resolve_data_dir(cli.data_dir);
    run_tui(data_dir).await
}

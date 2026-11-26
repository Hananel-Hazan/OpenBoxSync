use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "boxsync-ui", version, about = "On-demand GUI helper for BoxSync (Phase 5)")]
struct UiArgs {
    #[arg(long)]
    home: Option<PathBuf>,
    #[arg(long)]
    setup: bool,
    #[arg(long)]
    folders: bool,
    #[arg(long)]
    conflicts: bool,
    #[arg(long)]
    recovery: bool,
}

fn main() {
    let args = UiArgs::parse();
    println!(
        "boxsync-ui Phase 5 placeholder (setup={}, folders={}, conflicts={}, recovery={}).",
        args.setup, args.folders, args.conflicts, args.recovery
    );
}

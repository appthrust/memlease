use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use memlease::client::{Client, ERROR_LINE};
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Inspect a MemLease registry or serve a private workerd socket")]
struct Args {
    #[arg(long, value_name = "CLIENT.json")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inspect endpoints in configuration order. Unreachable entries are null.
    Status,
    /// List node IDs in the authenticated namespace.
    List,
    /// Read one node and its opaque version.
    Get { node: String },
    /// Serve a single workerd process on an absolute Unix socket path.
    Relay {
        #[arg(long, value_name = "PATH")]
        socket: PathBuf,
    },
}

fn main() -> Result<()> {
    // Set the creation mask before starting any runtime or resolver threads.
    rustix::process::umask(rustix::fs::Mode::from_bits_truncate(0o177));
    let args = Args::parse();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run(args))
}

async fn run(args: Args) -> Result<()> {
    let config = serde_json::from_slice(&std::fs::read(args.config)?)?;
    let mut client = Client::new(config)?;
    let result = match args.command {
        Command::Status => {
            let health = client.status().await?;
            println!("{}", serde_json::to_string(&health)?);
            ensure!(
                health.iter().all(Option::is_some),
                "registry endpoint unavailable"
            );
            return Ok(());
        }
        Command::List => client.list().await,
        Command::Get { node } => client.get(node).await,
        Command::Relay { socket } => return client.relay(&socket).await,
    };
    io::stdout()
        .lock()
        .write_all(result.as_deref().unwrap_or(ERROR_LINE))?;
    result.map(drop)
}

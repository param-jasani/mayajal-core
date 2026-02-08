mod commands;
mod db;
mod fs;
mod logging;
mod server;
mod state;
mod utils;

use anyhow::{Error, Result};
use clap::Parser;
use std::io::{self, Write};

#[derive(Parser, Debug)]
#[command(name = "Māyājāl Honeypot Core")]
#[command(about = "Rust-based SSH honeypot with virtual filesystem")]
struct Args {
    /// Start SSH server
    #[arg(long)]
    ssh: bool,

    /// SSH listen address
    #[arg(long, default_value = "0.0.0.0:2222")]
    ssh_addr: String,
    /// Path to central OS database
    #[arg(long, default_value = "db/os.db")]
    os_db: String,

    /// Path to user database (e.g., users_alice.db)
    #[arg(long, default_value = "db/users_alice.db")]
    user_db: String,

    /// Initialize databases (create tables and seed data)
    #[arg(long)]
    init: bool,

    /// Username for login (for CLI mode)
    #[arg(long, default_value = "alice")]
    user: String,

    /// Enable interactive mode
    #[arg(long)]
    interactive: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize logging
    env_logger::Builder::from_default_env()
        .format(|buf, record| {
            writeln!(
                buf,
                "[{}] {} - {}",
                chrono::Utc::now().format("%Y-%m-%d %H:%M:%S"),
                record.level(),
                record.args()
            )
        })
        .init();

    let args = Args::parse();

    log::info!("=== Māyājāl Honeypot Core ===");

    // Create log and db directories
    std::fs::create_dir_all("logs").ok();
    std::fs::create_dir_all("db").ok();

    // Initialize or connect to databases
    log::info!("Connecting to OS database: {}", args.os_db);
    let os_conn = match db::connect_os_db(&args.os_db) {
        Ok(conn) => conn,
        Err(e) => {
            log::error!("Failed to connect to OS DB: {}", e);
            return Err(Error::from(e));
        }
    };
    log::info!("✓ OS database connected");

    // Initialize user DB
    log::info!("Connecting to User database: {}", args.user_db);
    let _user_conn = match db::connect_user_db(&args.user_db) {
        Ok(conn) => {
            if args.init {
                let username = args
                    .user_db
                    .strip_prefix("db/users_")
                    .and_then(|s| s.strip_suffix(".db"))
                    .unwrap_or("alice");
                match db::init_user_db(&conn, username) {
                    Ok(_) => log::info!("✓ User database initialized for: {}", username),
                    Err(e) => return Err(Error::from(e)),
                }
            }
            conn
        }
        Err(e) => {
            log::error!("Failed to connect to user DB: {}", e);
            return Err(Error::from(e));
        }
    };

    if args.ssh {
        let ssh_addr_print = args.ssh_addr.clone();
        log::info!("Starting SSH honeypot server on {}...", ssh_addr_print);
        let os_conn = std::sync::Arc::new(tokio::sync::Mutex::new(os_conn));
        let server = server::HoneypotServer { os_conn };
        tokio::spawn(async move {
            use russh::server::{run, Config};
            let mut config = Config::default();
            config.auth_rejection_time = std::time::Duration::from_secs(1);
            config
                .keys
                .push(russh_keys::key::KeyPair::generate_ed25519().unwrap());
            let addr = args.ssh_addr;
            let config = std::sync::Arc::new(config);
            run(config, addr, server).await.unwrap();
        });
        println!(
            "SSH honeypot running on {}. Connect with: ssh -p {} <user>@localhost",
            ssh_addr_print,
            ssh_addr_print.split(':').last().unwrap_or("2222")
        );
        // Keep main alive
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    } else if args.interactive {
        log::info!("Starting interactive shell mode...");
        interactive_session(&args.os_db, &args.user_db, &args.user)?;
    } else {
        log::info!("✓ Databases ready. Use --interactive or --ssh flag to start shell.");
        println!("\n=== Māyājāl Honeypot Core Ready ===");
        println!("To start interactive mode: cargo run --release -- --interactive");
        println!("To start SSH honeypot: cargo run --release -- --ssh");
    }

    Ok(())
}

fn interactive_session(os_db_path: &str, user_db_path: &str, username: &str) -> Result<()> {
    // Open fresh connections for this session
    let os = db::connect_os_db(os_db_path)?;
    let user = db::connect_user_db(user_db_path)?;

    let mut dbs = db::DbConnections {
        os: &os,
        user: Some(user),
    };

    let home = format!("/home/{}", username);

    let mut state =
        state::SessionState::new(username, &home, user_db_path.to_string(), "127.0.0.1");

    // Try to read /etc/motd or /etc/issue from os.db for authentic banner
    use crate::fs::fs_read;
    let motd = fs_read("/etc/motd", &dbs)
        .ok()
        .and_then(|opt| opt.and_then(|v| String::from_utf8(v).ok()));
    let issue = fs_read("/etc/issue", &dbs)
        .ok()
        .and_then(|opt| opt.and_then(|v| String::from_utf8(v).ok()));

    if let Some(motd) = motd {
        println!("\n{}", motd.trim_end());
    } else if let Some(issue) = issue {
        println!("\n{}", issue.trim_end());
    } else {
        println!("\nWelcome to Linux");
    }
    println!("Type 'help' for available commands, 'exit' to quit\n");

    loop {
        print!("{} $ ", state.cwd);
        io::stdout().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        let cmd = input.trim();

        if cmd.is_empty() {
            continue;
        }

        state.add_to_history(cmd);

        match commands::resolve_command(cmd, &mut dbs, &mut state) {
            Ok(output) => {
                if !output.is_empty() {
                    print!("{}", output);
                }
                let _ = logging::log_entry(&state, cmd, &output);
            }
            Err(e) if e == "EXIT" => {
                println!("Goodbye!");
                break;
            }
            Err(e) => {
                eprintln!("{}", e);
            }
        }
    }

    Ok(())
}

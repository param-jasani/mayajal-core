# Māyājāl Honeypot Core

A Rust-based SSH honeypot server with virtual filesystem emulation powered by SQLite, implementing a micro-DB architecture for scalable and deceptive Linux environment simulation.

## WARNING!! THIS IS A PROTOTYPE AND IT IS EXTENSIVELY VIBE CODED, NEW FRAMEWORK WITH THE NECESSARY CHANGES IS UNDER DEVELOPMENT WILL SOON UPDATE ON THE SAME AND DELETE THIS REPO.

## Features

- **SSH Server**: Accepts connections on configurable port (default: 2222)
- **Virtual Filesystem**: Segregated SQLite databases for system files and per-user home directories
- **Micro-DB Structure**: 
  - Central `os.db` for Debian system files (excludes auth files for deception)
  - Per-user `users_<username>.db` for isolated personas
- **Tiered Command Resolution**:
  - **Tier 1**: Native in-memory commands (pwd, whoami, uname, echo, etc.)
  - **Tier 2**: Virtual filesystem operations (ls, cat, touch, mkdir, chmod, mv)
  - **Tier 3**: Not implemented (returns "command not found")
- **Session Logging**: Encrypted JSON logs with HMAC signatures
- **Memory Safety**: Written in Rust for protection against buffer overflows

## Project Structure

```
mayajal-core/
├── Cargo.toml              # Dependencies and build config
├── Cargo.lock              # Locked dependency versions
├── Dockerfile              # Container setup
├── README.md               # This file
├── src/
│   ├── main.rs             # Entry point and CLI args
│   ├── db.rs               # Database initialization and connections
│   ├── fs.rs               # Filesystem operations (read/write/ls/etc)
│   ├── server.rs           # SSH server implementation
│   ├── commands.rs         # Command parsing and resolution
│   ├── logging.rs          # Session and auth logging
│   ├── state.rs            # Session state management
│   └── utils.rs            # Utilities (timestamps, HMAC, path normalization)
├── db/                     # Database files (created at runtime)
│   ├── os.db               # Central OS database
│   └── users_alice.db      # Sample per-user database
└── logs/                   # Output logs (created at runtime)
    ├── honeypot.log        # Command execution logs
    └── auth.log            # Authentication attempt logs
```

## Prerequisites

- Rust 1.75+ (stable)
- Cargo (comes with Rust)
- SQLite3 (bundled via rusqlite)

## Installation

### Clone and Build

```bash
cd mayajal-core
cargo build --release
```

### Initialize Databases (First Run)

The project automatically creates and seeds databases on first run:

```bash
cargo run --release -- --init
```

This will:
1. Create/initialize `db/os.db` with Debian system files
2. Create/initialize `db/users_alice.db` with alice's home directory
3. Start the SSH server on `0.0.0.0:2222`

## Usage

### Start the Server

```bash
# With default settings
cargo run --release -- --init

# Or with custom paths
cargo run --release -- \
  --os-db db/os.db \
  --user-db db/users_alice.db \
  --bind 127.0.0.1 \
  --port 2222 \
  --init

# Set log level
RUST_LOG=debug cargo run --release -- --init
```

### Connect via SSH

```bash
# SSH to honeypot
ssh -p 2222 alice@localhost

# Use password: alice123
# Or via SSH client:
# ssh -p 2222 -o StrictHostKeyChecking=no alice@localhost
```

### Available Commands

#### Tier 1 (Native)
- `pwd` - Print working directory
- `whoami` - Current user
- `uname [-a]` - System information
- `cd <path>` - Change directory
- `echo <text>` - Echo text
- `history` - Show command history
- `clear` - Clear screen
- `help` - Show available commands
- `exit`, `quit`, `logout` - Disconnect

#### Tier 2 (Filesystem)
- `ls [path]` - List directory contents
- `cat <file>` - Read file (text/binary)
- `touch <file>` - Create empty file
- `mkdir <path>` - Create directory
- `chmod <perms> <file>` - Change permissions
- `mv <src> <dst>` - Move/rename file
- `write <file>` - (Future) Write file

### Example Session

```bash
$ ssh -p 2222 alice@localhost
password: alice123

Welcome to Debian Honeypot!
last login: never
$ pwd
/home/alice
$ ls
projects  Documents  .bashrc  .ssh
$ cat projects/notes.txt
Project ideas:
- Implement VFS
- Add LLM integration
- Docker scaling
$ cd projects
$ mkdir archive
$ touch archive/backup.txt
$ exit
```

## Docker Deployment

### Build Docker Image

```bash
docker build -t mayajal-honeypot .
```

### Run Container

```bash
# Mount os.db from host
docker run -p 2222:2222 \
  -v $(pwd)/db/os.db:/app/db/os.db \
  -v $(pwd)/logs:/app/logs \
  mayajal-honeypot

# Or with custom environment variables
docker run -p 2222:2222 \
  -e RUST_LOG=info \
  -v $(pwd)/db/os.db:/app/db/os.db \
  -v $(pwd)/logs:/app/logs \
  mayajal-honeypot \
  --os-db /app/db/os.db \
  --user-db /app/db/users_alice.db
```

## Database Schema

### files Table (Both OS and User DBs)

| Column       | Type    | Notes                           |
|-------------|---------|--------------------------------|
| id          | INTEGER | Primary key, auto-increment     |
| path        | TEXT    | Unique file path                |
| content     | BLOB    | File content (NULL for dirs)    |
| permissions | TEXT    | Unix permissions (e.g., 0755)   |
| owner       | TEXT    | File owner (e.g., root, alice)  |
| owner_group | TEXT    | File group (e.g., root, users)  |
| size        | INTEGER | File size in bytes              |
| mtime       | TEXT    | Modification time (ISO 8601)    |
| atime       | TEXT    | Access time (ISO 8601)          |
| ctime       | TEXT    | Change time (ISO 8601)          |
| is_dir      | BOOLEAN | 1 if directory, 0 if file      |

### users Table (User DB Only)

| Column       | Type    | Notes                          |
|-------------|---------|--------------------------------|
| username    | TEXT    | Primary key                    |
| password_hash | TEXT  | Password (plain for PoC)       |
| home_dir    | TEXT    | Home directory path            |
| description | TEXT    | User description/full name     |
| role        | TEXT    | Job role (for personas)        |
| company     | TEXT    | Company name                   |
| location    | TEXT    | Geographic location            |

## Logging

### Honeypot Log (`logs/honeypot.log`)

JSON entries with HMAC signature for command execution:

```json
{"timestamp":"2026-02-08T10:30:15Z","user":"alice","ip_address":"127.0.0.1","cwd":"/home/alice","command":"ls","output":"projects  Documents","user_db_path":"db/users_alice.db"}|<HMAC_SIGNATURE>
```

### Auth Log (`logs/auth.log`)

Simple text format for authentication attempts:

```
[2026-02-08T10:30:10Z] AUTH SUCCESS - User: alice, IP: 127.0.0.1
[2026-02-08T10:30:20Z] AUTH FAILED - User: bob, IP: 192.168.1.10
```

## Configuration

### CLI Arguments

```bash
cargo run --release -- --help
```

Options:
- `--os-db <PATH>` - Central OS database (default: db/os.db)
- `--user-db <PATH>` - Per-user database (default: db/users_alice.db)
- `--bind <ADDR>` - SSH server bind address (default: 0.0.0.0)
- `--port <PORT>` - SSH server port (default: 2222)
- `--init` - Initialize/seed databases on startup

### Environment Variables

- `RUST_LOG` - Set logging level (debug, info, warn, error)
  ```bash
  RUST_LOG=debug cargo run --release -- --init
  ```

## Development

### Run Tests

```bash
cargo test
cargo test -- --nocapture  # Show output
cargo test -- --test-threads=1  # Serial execution
```

### Build Documentation

```bash
cargo doc --open
```

### Format Code

```bash
cargo fmt
```

### Lint Code

```bash
cargo clippy
```

## Known Limitations (PoC)

1. **Password Storage**: Passwords stored as plaintext in user DB (use hash in production)
2. **Command Parsing**: No pipe/redirect support (`|`, `>`, `<`)
3. **Interactive Commands**: No vim, nano, less, bash REPL
4. **Network**: No actual network operations (`curl`, `wget`, etc.)
5. **Process Management**: No background jobs, `ps`, `kill`
6. **Cross-DB Operations**: File moves limited to same DB
7. **No LLM Integration**: Tier 3 commands not delegated to LLM
8. **Single User**: Pre-configured for single user (alice); extend via container-per-user

## Future Enhancements

- [ ] Integration with Deception Engine (LLM-1) for Tier 3 commands
- [ ] Persona Factory for diverse user profiles
- [ ] Docker container-per-user scaling
- [ ] Full bash parsing and execution
- [ ] Network simulation (TCP/UDP, DNS)
- [ ] Process and job management
- [ ] Lateral movement detection
- [ ] Production-grade authentication (bcrypt, OTP)
- [ ] Metrics and alerting integration
- [ ] Real-time visualization of attacks

## Troubleshooting

### Port Already in Use
```bash
# Use a different port
cargo run --release -- --port 3333 --init
```

### Database Errors
```bash
# Recreate databases
rm -rf db/
cargo run --release -- --init
```

### SSH Connection Refused
```bash
# Check server is running and listening
lsof -i :2222
netstat -tlnp | grep 2222
```

### Log Level Not Showing
```bash
RUST_LOG=debug cargo run --release -- --init
```

## Security Considerations

- **Run in Isolated VM**: Never expose to untrusted networks
- **User Isolation**: Per-container user DBs prevent cross-user data leaks
- **No Real Credentials**: Honeypot passwords are fake; don't reuse elsewhere
- **Log Encryption**: HMAC signatures verify log integrity (not for secrets)
- **Memory Safety**: Rust prevents buffer overflows and use-after-free

## References

- **Māyājāl Research Paper**: See `Māyājāl Research Paper - 1st Draft.pdf`
- **Russh SSH Library**: https://github.com/warp-tech/russh
- **Rusqlite**: https://github.com/rusqlite/rusqlite
- **Tokio Async Runtime**: https://tokio.rs

## License

Internal Use / Research Project

## Authors

- **Implementation**: Param Jasani, Nihar Kore
- **Original Research**: Māyājāl Framework

## Contact

For questions or contributions, contact: [research team email]

---

**Last Updated**: February 8, 2026  
**Version**: 0.1.0 (PoC - Micro-DB Structure)  
**State**: Active Development

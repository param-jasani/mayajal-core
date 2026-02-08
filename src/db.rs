/// List all users by scanning users table in all user DBs (for /home ls)
pub fn list_all_users() -> std::result::Result<Vec<String>, String> {
    let mut users = Vec::new();
    if let Ok(entries) = std::fs::read_dir("db") {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let fname = fname.to_string_lossy();
            if fname.starts_with("users_") && fname.ends_with(".db") {
                let username = fname.trim_start_matches("users_").trim_end_matches(".db");
                users.push(username.to_string());
            }
        }
    }
    users.sort();
    users.dedup();
    Ok(users)
}
use chrono::Utc;
use rusqlite::{params, Connection, Result};

pub struct DbConnections<'a> {
    pub os: &'a Connection,
    pub user: Option<Connection>,
}

pub fn connect_os_db(os_path: &str) -> Result<Connection> {
    let conn = Connection::open(os_path)?;
    init_os_schema(&conn)?;
    init_os_db(&conn)?;
    Ok(conn)
}

pub fn connect_user_db(user_path: &str) -> Result<Connection> {
    let conn = Connection::open(user_path)?;
    init_files_schema(&conn)?;
    init_users_schema(&conn)?;
    Ok(conn)
}

fn init_os_schema(conn: &Connection) -> Result<()> {
    init_files_schema(conn)
}

fn init_files_schema(conn: &Connection) -> Result<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY,
            path TEXT UNIQUE NOT NULL,
            content BLOB,
            permissions TEXT NOT NULL DEFAULT '0644',
            owner TEXT NOT NULL,
            owner_group TEXT NOT NULL,
            size INTEGER NOT NULL DEFAULT 0,
            mtime TEXT NOT NULL,
            atime TEXT NOT NULL,
            ctime TEXT NOT NULL,
            is_dir BOOLEAN NOT NULL DEFAULT 0
        )",
        [],
    )?;
    Ok(())
}

fn init_users_schema(conn: &Connection) -> Result<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT,
            home_dir TEXT,
            description TEXT,
            role TEXT,
            company TEXT,
            location TEXT
        )",
        [],
    )?;
    Ok(())
}

pub fn init_os_db(conn: &Connection) -> Result<()> {
    let now = Utc::now().to_rfc3339();

    // Check if files already exist
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM files", [], |row| row.get(0))
        .unwrap_or(0);

    if count > 0 {
        return Ok(()); // Already initialized
    }

    let system_files: Vec<(&str, Option<&[u8]>, &str, &str, &str, bool)> = vec![
        (
            "/etc/motd",
            Some(b"Welcome to Debian Honeypot!\nLast login: Never"),
            "0644",
            "root",
            "root",
            false,
        ),
        (
            "/etc/hosts",
            Some(b"127.0.0.1\tlocalhost\n::1\t\tlocalhost\n"),
            "0644",
            "root",
            "root",
            false,
        ),
        (
            "/etc/hostname",
            Some(b"debian-honeypot"),
            "0644",
            "root",
            "root",
            false,
        ),
        (
            "/etc/os-release",
            Some(b"NAME=\"Debian GNU/Linux\"\nVERSION=\"12 (bookworm)\"\nID=debian\n"),
            "0644",
            "root",
            "root",
            false,
        ),
        (
            "/proc/cpuinfo",
            Some(b"processor\t: 0\nvendor_id\t: GenuineIntel\n"),
            "0444",
            "root",
            "root",
            false,
        ),
        (
            "/proc/meminfo",
            Some(b"MemTotal:\t8192000 kB\nMemFree:\t6144000 kB\n"),
            "0444",
            "root",
            "root",
            false,
        ),
        (
            "/proc/uptime",
            Some(b"123456.78 987654.32"),
            "0444",
            "root",
            "root",
            false,
        ),
        (
            "/bin/ls",
            Some(b"#!/bin/bash\necho listing"),
            "0755",
            "root",
            "root",
            false,
        ),
        (
            "/bin/cat",
            Some(b"#!/bin/bash\necho content"),
            "0755",
            "root",
            "root",
            false,
        ),
        (
            "/bin/pwd",
            Some(b"#!/bin/bash\necho /home/alice"),
            "0755",
            "root",
            "root",
            false,
        ),
        (
            "/bin/whoami",
            Some(b"#!/bin/bash\necho alice"),
            "0755",
            "root",
            "root",
            false,
        ),
        (
            "/bin/uname",
            Some(b"#!/bin/bash\necho Linux"),
            "0755",
            "root",
            "root",
            false,
        ),
        (
            "/etc/network/interfaces",
            Some(b"auto lo\niface lo inet loopback\n"),
            "0644",
            "root",
            "root",
            false,
        ),
        (
            "/etc/ssh/sshd_config",
            Some(b"Port 22\nPermitRootLogin no\nPasswordAuthentication yes\n"),
            "0600",
            "root",
            "root",
            false,
        ),
        ("/", None, "0755", "root", "root", true),
        ("/etc", None, "0755", "root", "root", true),
        ("/bin", None, "0755", "root", "root", true),
        ("/proc", None, "0555", "root", "root", true),
    ];

    for (path, content, perms, owner, group, is_dir) in system_files {
        let size = if let Some(c) = content {
            c.len() as i32
        } else {
            0
        };

        conn.execute(
            "INSERT OR IGNORE INTO files (path, content, permissions, owner, owner_group, size, mtime, atime, ctime, is_dir)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![path, content, perms, owner, group, size, now, now, now, is_dir as i32],
        )?;
    }

    Ok(())
}

pub fn init_user_db(conn: &Connection, username: &str) -> Result<()> {
    let now = Utc::now().to_rfc3339();

    // Insert user record with password set to username
    conn.execute(
        "INSERT OR IGNORE INTO users (username, password_hash, home_dir, description, role, company, location)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![username, username, format!("/home/{}", username), format!("{} user", username), "user", "ACME Corp", "Remote"],
    )?;

    // Check if user exists
    let user_home = format!("/home/{}", username);
    let user_exists: bool = conn
        .query_row(
            "SELECT COUNT(*) FROM files WHERE path = ?",
            params![&user_home],
            |row| {
                let count: i64 = row.get(0)?;
                Ok(count > 0)
            },
        )
        .unwrap_or(false);

    if user_exists {
        return Ok(()); // Already initialized
    }

    // Build file paths with proper string lifetimes
    let bashrc = format!("{}/.bashrc", user_home);
    let ssh_dir = format!("{}/.ssh", user_home);
    let ssh_keys = format!("{}/.ssh/authorized_keys", user_home);
    let projects = format!("{}/projects", user_home);
    let documents = format!("{}/Documents", user_home);

    let user_files: Vec<(&str, Option<&[u8]>, &str, &str, &str, bool)> = vec![
        ("/home", None, "0755", "root", "root", true),
        (&user_home, None, "0755", username, "users", true),
        (&bashrc, Some(b"export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nalias ll=\"ls -la\"\n"), "0644", username, "users", false),
        (&ssh_dir, None, "0700", username, "users", true),
        (&ssh_keys, Some(b"ssh-rsa AAAAB3... user@localhost\n"), "0600", username, "users", false),
        (&projects, None, "0755", username, "users", true),
        (&documents, None, "0755", username, "users", true),
    ];

    for (path, content, perms, owner, group, is_dir) in user_files {
        let size = if let Some(c) = content {
            c.len() as i32
        } else {
            0
        };

        conn.execute(
            "INSERT OR IGNORE INTO files (path, content, permissions, owner, owner_group, size, mtime, atime, ctime, is_dir)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![path, content, perms, owner, group, size, &now, &now, &now, is_dir as i32],
        )?;
    }

    Ok(())
}

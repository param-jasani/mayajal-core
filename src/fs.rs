use crate::db::DbConnections;
use crate::utils::normalize_path;
use chrono::Utc;
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};

/// Resolves a path to an absolute, normalized form, handling relative paths (..), current dir (.), etc.
/// Handles both absolute paths (/foo/bar) and relative paths (foo, .., ./file).
pub fn resolve_full_path(cwd: &str, input: &str) -> String {
    let input = input.trim();
    if input.is_empty() {
        return cwd.to_string();
    }

    // If input is absolute, normalize it directly; otherwise join with cwd
    let joined = if input.starts_with('/') {
        input.to_string()
    } else {
        // Ensure we join with a single slash
        let cwd_clean = if cwd == "/" { "" } else { cwd };
        format!("{}/{}", cwd_clean.trim_end_matches('/'), input)
    };

    // Use normalize_path to handle .. and . components reliably and preserve leading slash
    let normalized = crate::utils::normalize_path(&joined);
    normalized
}

/// Wrapper for backwards compatibility
pub fn resolve_path(cwd: &str, input: &str) -> String {
    resolve_full_path(cwd, input)
}

/// Checks if a file or directory exists in the correct DB (os or user)
pub fn fs_exists(path: &str, conns: &DbConnections) -> std::result::Result<bool, String> {
    let normalized = normalize_path(path);
    
    // /home paths and /home itself should be checked in user DB if available
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    
    if use_user_db {
        let conn = conns.user.as_ref().ok_or("User DB not connected")?;
        let mut stmt = conn
            .prepare("SELECT 1 FROM files WHERE path = ?")
            .map_err(|e| e.to_string())?;
        Ok(stmt
            .exists(params![&normalized])
            .map_err(|e| e.to_string())?)
    } else {
        let mut stmt = conns
            .os
            .prepare("SELECT 1 FROM files WHERE path = ?")
            .map_err(|e| e.to_string())?;
        Ok(stmt
            .exists(params![&normalized])
            .map_err(|e| e.to_string())?)
    }
}

/// Checks if a path is a directory
pub fn fs_is_dir(path: &str, conns: &DbConnections) -> std::result::Result<bool, String> {
    let normalized = normalize_path(path);
    
    // /home paths and /home itself should be checked in user DB if available
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    
    if use_user_db {
        let conn = conns.user.as_ref().ok_or("User DB not connected")?;
        let mut stmt = conn
            .prepare("SELECT is_dir FROM files WHERE path = ?")
            .map_err(|e| e.to_string())?;
        let is_dir: Option<i32> = stmt.query_row(params![&normalized], |row| row.get(0)).ok();
        Ok(is_dir == Some(1))
    } else {
        let mut stmt = conns
            .os
            .prepare("SELECT is_dir FROM files WHERE path = ?")
            .map_err(|e| e.to_string())?;
        let is_dir: Option<i32> = stmt.query_row(params![&normalized], |row| row.get(0)).ok();
        Ok(is_dir == Some(1))
    }
}

/// Change directory, with error if not exists or not a directory
pub fn fs_cd(cwd: &str, input: &str, conns: &DbConnections) -> std::result::Result<String, String> {
    let target = resolve_path(cwd, input);
    if !fs_exists(&target, conns)? {
        return Err(format!("bash: cd: {}: No such file or directory", input));
    }
    if !fs_is_dir(&target, conns)? {
        return Err(format!("bash: cd: {}: Not a directory", input));
    }
    Ok(target)
}

/// Actually creates/updates a file (touch, echo > file, etc.)
pub fn fs_touch(path: &str, user: &str, conns: &DbConnections) -> std::result::Result<(), String> {
    let normalized = normalize_path(path);
    let now = Utc::now().to_rfc3339();
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    
    let (conn, owner, group): (&Connection, &str, &str) = if use_user_db {
        (
            conns.user.as_ref().ok_or("User DB not connected")?,
            user,
            "users",
        )
    } else {
        (conns.os, "root", "root")
    };
    // Check parent dir exists
    let parent = Path::new(&normalized)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or("/".to_string());
    let mut stmt = conn
        .prepare("SELECT is_dir FROM files WHERE path = ?")
        .map_err(|e| e.to_string())?;
    let parent_is_dir: Option<i32> = stmt.query_row(params![&parent], |row| row.get(0)).ok();
    if parent_is_dir != Some(1) {
        return Err("No such file or directory".to_string());
    }
    // Insert or update file
    conn.execute(
        "INSERT INTO files (path, content, permissions, owner, owner_group, size, mtime, atime, ctime, is_dir)
         VALUES (?, NULL, '0644', ?, ?, 0, ?, ?, ?, 0)
         ON CONFLICT(path) DO UPDATE SET mtime=excluded.mtime, atime=excluded.atime",
        params![&normalized, owner, group, &now, &now, &now],
    ).map_err(|e| e.to_string())?;
    Ok(())
}

/// Actually creates a directory (mkdir)
pub fn fs_mkdir(path: &str, user: &str, conns: &DbConnections) -> std::result::Result<(), String> {
    let normalized = normalize_path(path);
    let now = Utc::now().to_rfc3339();
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    
    let (conn, owner, group): (&Connection, &str, &str) = if use_user_db {
        (
            conns.user.as_ref().ok_or("User DB not connected")?,
            user,
            "users",
        )
    } else {
        (conns.os, "root", "root")
    };
    // Check parent dir exists
    let parent = Path::new(&normalized)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or("/".to_string());
    let mut stmt = conn
        .prepare("SELECT is_dir FROM files WHERE path = ?")
        .map_err(|e| e.to_string())?;
    let parent_is_dir: Option<i32> = stmt.query_row(params![&parent], |row| row.get(0)).ok();
    if parent_is_dir != Some(1) {
        return Err("No such file or directory".to_string());
    }
    // Insert dir
    conn.execute(
        "INSERT INTO files (path, content, permissions, owner, owner_group, size, mtime, atime, ctime, is_dir)
         VALUES (?, NULL, '0755', ?, ?, 0, ?, ?, ?, 1)",
        params![&normalized, owner, group, &now, &now, &now],
    ).map_err(|e| e.to_string())?;
    Ok(())
}

/// Actually creates/updates a file with content (echo > file, etc.)
pub fn fs_create_file(
    path: &str,
    content: &[u8],
    user: &str,
    conns: &DbConnections,
) -> std::result::Result<(), String> {
    let normalized = normalize_path(path);
    let now = Utc::now().to_rfc3339();
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    
    let (conn, owner, group): (&Connection, &str, &str) = if use_user_db {
        (
            conns.user.as_ref().ok_or("User DB not connected")?,
            user,
            "users",
        )
    } else {
        (conns.os, "root", "root")
    };
    // Check parent dir exists
    let parent = Path::new(&normalized)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or("/".to_string());
    let mut stmt = conn
        .prepare("SELECT is_dir FROM files WHERE path = ?")
        .map_err(|e| e.to_string())?;
    let parent_is_dir: Option<i32> = stmt.query_row(params![&parent], |row| row.get(0)).ok();
    if parent_is_dir != Some(1) {
        return Err("No such file or directory".to_string());
    }
    // Insert or update file
    conn.execute(
        "INSERT INTO files (path, content, permissions, owner, owner_group, size, mtime, atime, ctime, is_dir)
         VALUES (?, ?, '0644', ?, ?, ?, ?, ?, ?, 0)
         ON CONFLICT(path) DO UPDATE SET content=excluded.content, size=excluded.size, mtime=excluded.mtime, atime=excluded.atime",
        params![&normalized, content, owner, group, content.len() as i64, &now, &now, &now],
    ).map_err(|e| e.to_string())?;
    Ok(())
}

/// Reads file content
pub fn fs_read(path: &str, conns: &DbConnections) -> std::result::Result<Option<Vec<u8>>, String> {
    let normalized = normalize_path(path);
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    
    if use_user_db {
        let conn = conns.user.as_ref().ok_or("User DB not connected")?;
        let mut stmt = conn
            .prepare("SELECT content FROM files WHERE path = ?")
            .map_err(|e| e.to_string())?;
        match stmt.query_row(params![&normalized], |row| row.get::<_, Option<Vec<u8>>>(0)) {
            Ok(opt) => Ok(Some(opt.unwrap_or_default())),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    } else {
        let mut stmt = conns
            .os
            .prepare("SELECT content FROM files WHERE path = ?")
            .map_err(|e| e.to_string())?;
        match stmt.query_row(params![&normalized], |row| row.get::<_, Option<Vec<u8>>>(0)) {
            Ok(opt) => Ok(Some(opt.unwrap_or_default())),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// List directory contents, with special handling for /home and root
pub fn fs_ls(path: &str, conns: &DbConnections) -> std::result::Result<Vec<String>, String> {
    let normalized = normalize_path(path);
    
    // Special case: root directory - list critical system dirs
    if normalized == "/" {
        let mut names = vec![
            "bin".to_string(),
            "etc".to_string(),
            "home".to_string(),
            "usr".to_string(),
            "var".to_string(),
            "tmp".to_string(),
            "root".to_string(),
            "lib".to_string(),
            "dev".to_string(),
            "sys".to_string(),
            "proc".to_string(),
        ];
        // Also add any additional dirs from os.db (only immediate children)
        let pattern = "/%";
        let mut stmt = conns
            .os
            .prepare("SELECT path FROM files WHERE path LIKE ? AND path NOT LIKE '/%/%'")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![pattern], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        for r in rows {
            if let Ok(p) = r {
                if let Some(name) = p.strip_prefix('/') {
                    if !name.is_empty() && !name.contains('/') {
                        names.push(name.to_string());
                    }
                }
            }
        }
        names.sort();
        names.dedup();
        return Ok(names);
    }
    
    // Special case: /home → list all user dirs dynamically
    if normalized == "/home" {
        let mut user_dirs = Vec::new();
        // Try users table in current user DB
        if let Some(user_conn) = &conns.user {
            let mut stmt = user_conn
                .prepare("SELECT username FROM users")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            for r in rows {
                if let Ok(username) = r {
                    user_dirs.push(username);
                }
            }
        }
        user_dirs.sort();
        user_dirs.dedup();
        return Ok(user_dirs);
    }
    
    // Normal directory listing for /home/<user> and other paths
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    let (conn, base) = if use_user_db {
        (
            conns.user.as_ref().ok_or("User DB not connected")?,
            &normalized,
        )
    } else {
        (conns.os, &normalized)
    };
    
    let pattern = format!("{}/%", base);
    let deeper = format!("{}/%/%", base);
    let mut stmt = conn
        .prepare("SELECT path FROM files WHERE path LIKE ? AND path NOT LIKE ?")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![pattern, deeper], |row| row.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    
    let mut names = Vec::new();
    let prefix = format!("{}/", base);
    for r in rows {
        if let Ok(p) = r {
            if let Some(name) = p.strip_prefix(&prefix) {
                if !name.is_empty() && !name.contains('/') {
                    names.push(name.to_string());
                }
            }
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// Permanently delete a file (rm command)
pub fn fs_rm(path: &str, conns: &DbConnections) -> std::result::Result<(), String> {
    let normalized = normalize_path(path);
    if normalized == "/" {
        return Err("rm: cannot remove root".to_string());
    }
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    
    let conn = if use_user_db {
        conns.user.as_ref().ok_or("User DB not connected")?
    } else {
        conns.os
    };
    conn.execute("DELETE FROM files WHERE path = ?", params![&normalized])
        .map_err(|e| format!("rm: {}", e.to_string()))?;
    Ok(())
}

/// Permanently delete a directory (rmdir command)
pub fn fs_rmdir(path: &str, conns: &DbConnections) -> std::result::Result<(), String> {
    let normalized = normalize_path(path);
    if normalized == "/" {
        return Err("rmdir: cannot remove root".to_string());
    }
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    
    let conn = if use_user_db {
        conns.user.as_ref().ok_or("User DB not connected")?
    } else {
        conns.os
    };
    // Check if directory is empty
    let pattern = format!("{}/%", normalized);
    let mut stmt = conn
        .prepare("SELECT COUNT(*) FROM files WHERE path LIKE ?")
        .map_err(|e| e.to_string())?;
    let count: i64 = stmt
        .query_row(params![&pattern], |row| row.get(0))
        .unwrap_or(0);
    if count > 0 {
        return Err("rmdir: Directory not empty".to_string());
    }
    // Delete the directory itself
    conn.execute("DELETE FROM files WHERE path = ?", params![&normalized])
        .map_err(|e| format!("rmdir: {}", e.to_string()))?;
    Ok(())
}

/// Append to file
pub fn fs_append(
    path: &str,
    content: &[u8],
    conns: &DbConnections,
) -> std::result::Result<(), String> {
    let normalized = normalize_path(path);
    let now = Utc::now().to_rfc3339();
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    
    let conn = if use_user_db {
        conns.user.as_ref().ok_or("User DB not connected")?
    } else {
        conns.os
    };
    
    // Read existing content
    let mut stmt = conn
        .prepare("SELECT content, size FROM files WHERE path = ?")
        .map_err(|e| e.to_string())?;
    
    let existing_content: Option<Vec<u8>> =
        match stmt.query_row(params![&normalized], |row| {
            Ok((row.get(0)?, row.get::<_, i64>(1)?))
        }) {
            Ok((Some(c), _)) => Some(c),
            Ok((None, _)) => None,
            Err(_) => return Err("File not found".to_string()),
        };
    
    // Combine content
    let mut new_content = existing_content.unwrap_or_default();
    new_content.extend_from_slice(content);
    
    // Update
    conn.execute(
        "UPDATE files SET content = ?, size = ?, mtime = ?, atime = ? WHERE path = ?",
        params![
            &new_content,
            new_content.len() as i64,
            &now,
            &now,
            &normalized
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Get file metadata without reading content
pub fn fs_stat(path: &str, conns: &DbConnections) -> std::result::Result<Option<FileStat>, String> {
    let normalized = normalize_path(path);
    let use_user_db = normalized.starts_with("/home") || normalized == "/home";
    
    let conn = if use_user_db {
        conns.user.as_ref().ok_or("User DB not connected")?
    } else {
        conns.os
    };
    
    let mut stmt = conn
        .prepare(
            "SELECT is_dir, size, permissions, owner, owner_group, mtime, ctime
             FROM files WHERE path = ?",
        )
        .map_err(|e| e.to_string())?;
    
    match stmt.query_row(params![&normalized], |row| {
        Ok(FileStat {
            is_dir: row.get::<_, i32>(0)? == 1,
            size: row.get(1)?,
            permissions: row.get(2)?,
            owner: row.get(3)?,
            group: row.get(4)?,
            mtime: row.get(5)?,
            ctime: row.get(6)?,
        })
    }) {
        Ok(stat) => Ok(Some(stat)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

pub struct FileStat {
    pub is_dir: bool,
    pub size: i64,
    pub permissions: String,
    pub owner: String,
    pub group: String,
    pub mtime: String,
    pub ctime: String,
}

// ...other helpers as needed...

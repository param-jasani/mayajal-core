use crate::{
    db::DbConnections,
    fs::{fs_append, fs_create_file, fs_exists, fs_is_dir, fs_ls, fs_mkdir, 
         fs_read, fs_rm, fs_rmdir, fs_touch, resolve_full_path},
    state::SessionState,
};

pub fn resolve_command(
    cmd: &str,
    conns: &mut DbConnections,
    state: &mut SessionState,
) -> std::result::Result<String, String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }

    // Pre-process to handle common typos and aliases
    let processed = if trimmed.starts_with("cd..") && !trimmed.starts_with("cd ../") {
        trimmed.replacen("cd..", "cd ..", 1)
    } else {
        trimmed.to_string()
    };

    let parts: Vec<&str> = processed.split_whitespace().collect();
    if parts.is_empty() {
        return Ok(String::new());
    }

    let command = parts[0];
    let args = &parts[1..];

    match command {
        "pwd" => Ok(format!("{}\n", state.cwd)),
        "whoami" => Ok(format!("{}\n", state.user)),
        "uname" => {
            if args.is_empty() || (args.len() > 0 && args[0] != "-a") {
                Ok("Linux\n".to_string())
            } else {
                Ok("Linux debian-honeypot 5.10.0-13-amd64 #1 SMP Debian 5.10.106-1 (2022-03-17) x86_64 GNU/Linux\n".to_string())
            }
        }
        "cd" => {
            let target = if args.is_empty() {
                format!("/home/{}", state.user)
            } else {
                // Parse cd arguments: handle "cd ~", "cd ..", "cd /", "cd -", etc.
                match args[0] {
                    "~" => format!("/home/{}", state.user),
                    "-" => state.cwd.clone(), // cd - would toggle, but we'll keep current for simplicity
                    arg => resolve_full_path(&state.cwd, arg),
                }
            };
            
            // Verify target exists and is a directory
            match fs_exists(&target, conns) {
                Ok(exists) if !exists => {
                    let display_arg = if args.is_empty() {
                        "~".to_string()
                    } else {
                        args[0].to_string()
                    };
                    Err(format!("bash: cd: {}: No such file or directory", display_arg))
                }
                Ok(_) => {
                    match fs_is_dir(&target, conns) {
                        Ok(true) => {
                            state.cwd = target;
                            Ok(String::new())
                        }
                        Ok(false) => {
                            let display_arg = if args.is_empty() {
                                "~".to_string()
                            } else {
                                args[0].to_string()
                            };
                            Err(format!("bash: cd: {}: Not a directory", display_arg))
                        }
                        Err(e) => Err(format!("bash: cd: {}", e)),
                    }
                }
                Err(e) => Err(format!("bash: cd: {}", e)),
            }
        }
        "echo" => {
            // echo [args...] or echo ... > file or echo ... >> file
            if let Some(idx) = args.iter().position(|&a| a == ">") {
                if idx + 1 < args.len() {
                    let content = args[..idx].join(" ");
                    let file = args[idx + 1];
                    let target = resolve_full_path(&state.cwd, file);
                    match fs_create_file(&target, content.as_bytes(), &state.user, conns) {
                        Ok(_) => Ok(String::new()),
                        Err(e) => Err(format!("echo: {}", e)),
                    }
                } else {
                    Err("echo: syntax error near unexpected token `newline'".to_string())
                }
            } else if let Some(idx) = args.iter().position(|&a| a == ">>") {
                if idx + 1 < args.len() {
                    let content = args[..idx].join(" ");
                    let file = args[idx + 1];
                    let target = resolve_full_path(&state.cwd, file);
                    match fs_append(&target, content.as_bytes(), conns) {
                        Ok(_) => Ok(String::new()),
                        Err(e) => Err(format!("echo: {}", e)),
                    }
                } else {
                    Err("echo: syntax error near unexpected token `newline'".to_string())
                }
            } else {
                Ok(format!("{}\n", args.join(" ")))
            }
        }
        "history" => Ok(format!("{}\n", state.history.join("\n"))),
        "clear" => Ok("\x1b[2J\x1b[H".to_string()),
        "help" => Ok("Available commands:\n  pwd, whoami, uname, cd, echo, history, ls, cat, \n  touch, mkdir, rm, rmdir, chmod, help, exit\n".to_string()),
        "ls" => {
            let path = if args.is_empty() {
                &state.cwd
            } else {
                args[0]
            };
            let target = resolve_full_path(&state.cwd, path);
            match fs_ls(&target, conns) {
                Ok(files) => {
                    if files.is_empty() {
                        Ok(String::new())
                    } else {
                        Ok(files.join("  ") + "\n")
                    }
                }
                Err(e) => Err(format!("ls: {}", e)),
            }
        }
        "cat" => {
            if args.is_empty() {
                return Err("cat: missing argument".to_string());
            }
            let target = resolve_full_path(&state.cwd, args[0]);
            match fs_read(&target, conns) {
                Ok(Some(content)) => {
                    match String::from_utf8(content) {
                        Ok(s) => {
                            if s.ends_with('\n') {
                                Ok(s)
                            } else {
                                Ok(format!("{}\n", s))
                            }
                        }
                        Err(_) => Ok("[binary content]\n".to_string()),
                    }
                }
                Ok(None) => Err(format!("cat: {}: No such file or directory", args[0])),
                Err(e) => Err(format!("cat: {}", e)),
            }
        }
        "touch" => {
            if args.is_empty() {
                return Err("touch: missing argument".to_string());
            }
            let target = resolve_full_path(&state.cwd, args[0]);
            
            // touch should create file if it doesn't exist, update mtime if it does
            match fs_exists(&target, conns) {
                Ok(exists) => {
                    if exists {
                        // Update mtime by "touching" the file
                        match fs_touch(&target, &state.user, conns) {
                            Ok(_) => Ok(String::new()),
                            Err(e) => Err(format!("touch: {}", e)),
                        }
                    } else {
                        // Create new file
                        match fs_touch(&target, &state.user, conns) {
                            Ok(_) => Ok(String::new()),
                            Err(e) => Err(format!("touch: {}", e)),
                        }
                    }
                }
                Err(e) => Err(format!("touch: {}", e)),
            }
        }
        "mkdir" => {
            if args.is_empty() {
                return Err("mkdir: missing argument".to_string());
            }
            let target = resolve_full_path(&state.cwd, args[0]);
            
            // Check for -p flag (create parent dirs)
            let _recursive = args.len() > 1 && args[0] == "-p";
            
            // For now, simple mkdir without -p support
            match fs_mkdir(&target, &state.user, conns) {
                Ok(_) => Ok(String::new()),
                Err(e) => Err(format!("mkdir: {}", e)),
            }
        }
        "rm" => {
            if args.is_empty() {
                return Err("rm: missing argument".to_string());
            }
            let target = resolve_full_path(&state.cwd, args[0]);
            
            // Check if it's a directory
            match fs_is_dir(&target, conns) {
                Ok(true) => Err("rm: cannot remove directory (use rmdir or rm -r)".to_string()),
                Ok(false) => {
                    match fs_rm(&target, conns) {
                        Ok(_) => Ok(String::new()),
                        Err(e) => Err(format!("rm: {}", e)),
                    }
                }
                Err(e) => Err(format!("rm: {}", e)),
            }
        }
        "rmdir" => {
            if args.is_empty() {
                return Err("rmdir: missing argument".to_string());
            }
            let target = resolve_full_path(&state.cwd, args[0]);
            
            match fs_rmdir(&target, conns) {
                Ok(_) => Ok(String::new()),
                Err(e) => Err(format!("rmdir: {}", e)),
            }
        }
        "exit" | "quit" | "logout" => Err("EXIT".to_string()),
        _ => Err(format!("{}: command not found\n", command)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pwd_command() {
        let os_conn = rusqlite::Connection::open_in_memory().unwrap();
        let mut conns = DbConnections {
            os: &os_conn,
            user: Some(rusqlite::Connection::open_in_memory().unwrap()),
        };
        let mut state = SessionState::new(
            "alice",
            "/home/alice",
            "db/users_alice.db".to_string(),
            "127.0.0.1",
        );

        let result = resolve_command("pwd", &mut conns, &mut state).unwrap();
        assert_eq!(result, "/home/alice\n");
    }

    #[test]
    fn test_whoami_command() {
        let os_conn = rusqlite::Connection::open_in_memory().unwrap();
        let mut conns = DbConnections {
            os: &os_conn,
            user: Some(rusqlite::Connection::open_in_memory().unwrap()),
        };
        let mut state = SessionState::new(
            "alice",
            "/home/alice",
            "db/users_alice.db".to_string(),
            "127.0.0.1",
        );

        let result = resolve_command("whoami", &mut conns, &mut state).unwrap();
        assert_eq!(result, "alice\n");
    }
}

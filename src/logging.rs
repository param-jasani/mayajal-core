use crate::state::SessionState;
use crate::utils::{compute_hmac, get_timestamp};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;

#[derive(Serialize, Deserialize, Debug)]
pub struct LogEntry {
    pub timestamp: String,
    pub user: String,
    pub ip_address: String,
    pub cwd: String,
    pub command: String,
    pub output: String,
    pub user_db_path: String,
}

impl LogEntry {
    pub fn new(
        user: &str,
        ip: &str,
        cwd: &str,
        command: &str,
        output: &str,
        db_path: &str,
    ) -> Self {
        Self {
            timestamp: get_timestamp(),
            user: user.to_string(),
            ip_address: ip.to_string(),
            cwd: cwd.to_string(),
            command: command.to_string(),
            output: output.to_string(),
            user_db_path: db_path.to_string(),
        }
    }

    pub fn sign(&self, secret: &[u8]) -> String {
        let json = serde_json::to_string(self).expect("JSON serialization failed");
        let signature = compute_hmac(json.as_bytes(), secret);
        format!("{}|{}", json, signature)
    }
}

pub fn log_entry(
    state: &SessionState,
    input: &str,
    output: &str,
) -> std::result::Result<(), String> {
    let entry = LogEntry::new(
        &state.user,
        &state.ip_address,
        &state.cwd,
        input,
        output,
        &state.user_db_path,
    );

    let signed = entry.sign(b"mayajal-secret");

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("logs/honeypot.log")
        .map_err(|e| format!("Log file error: {}", e))?;

    writeln!(file, "{}", signed).map_err(|e| format!("Write error: {}", e))?;

    Ok(())
}

pub fn log_auth_attempt(user: &str, ip: &str, success: bool) -> std::result::Result<(), String> {
    let status = if success { "SUCCESS" } else { "FAILED" };
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("logs/auth.log")
        .map_err(|e| format!("Log file error: {}", e))?;

    writeln!(
        file,
        "[{}] AUTH {} - User: {}, IP: {}",
        get_timestamp(),
        status,
        user,
        ip
    )
    .map_err(|e| format!("Write error: {}", e))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_entry_creation() {
        let entry = LogEntry::new(
            "alice",
            "127.0.0.1",
            "/home/alice",
            "ls",
            "file.txt",
            "db_path",
        );
        assert_eq!(entry.user, "alice");
        assert_eq!(entry.ip_address, "127.0.0.1");
        assert_eq!(entry.command, "ls");
    }

    #[test]
    fn test_log_entry_sign() {
        let entry = LogEntry::new(
            "alice",
            "127.0.0.1",
            "/home/alice",
            "ls",
            "file.txt",
            "db_path",
        );
        let signed = entry.sign(b"secret");
        assert!(signed.contains("|"));
    }
}

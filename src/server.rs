use crate::{
    commands::resolve_command, db::connect_user_db, logging::log_entry, state::SessionState,
};
use rusqlite::Connection;
use russh::{
    server::{Auth, Handler, Server, Session},
    ChannelId,
};
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct HoneypotServer {
    pub os_conn: Arc<Mutex<Connection>>,
}

impl Server for HoneypotServer {
    type Handler = HoneypotHandler;

    fn new_client(&mut self, addr: Option<std::net::SocketAddr>) -> Self::Handler {
        let ip = addr
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        HoneypotHandler {
            os_conn: self.os_conn.clone(),
            user: None,
            authenticated: false,
            ip,
            shell_active: false,
            input_buffer: String::new(),
            session_state: None,
            user_db_conn: None,
        }
    }
}

pub struct HoneypotHandler {
    os_conn: Arc<Mutex<Connection>>,
    user: Option<String>,
    authenticated: bool,
    ip: String,
    shell_active: bool,
    input_buffer: String,
    session_state: Option<SessionState>,  // Persistent state across commands
    user_db_conn: Option<Connection>,      // Persistent user DB connection
}

#[async_trait::async_trait]
impl Handler for HoneypotHandler {
    type Error = anyhow::Error;

    async fn auth_password(mut self, user: &str, password: &str) -> Result<(Self, Auth), Self::Error> {
        log::info!("Auth attempt for user: {} from IP: {}", user, self.ip);
        let user_db_path = format!("db/users_{}.db", user);
        match connect_user_db(&user_db_path) {
            Ok(user_conn) => {
                // Try to read existing password_hash for the user. Scope the statement
                // in its own block so its borrow doesn't live across the move of user_conn.
                let existing_pw: Option<String> = {
                    match user_conn.prepare("SELECT password_hash FROM users WHERE username = ?") {
                        Ok(mut stmt) => stmt.query_row([user], |row| row.get::<_, String>(0)).ok(),
                        Err(_) => None,
                    }
                };

                // If user not present in users table, initialize a default user record
                if existing_pw.is_none() {
                    let _ = crate::db::init_user_db(&user_conn, user);
                }

                // Update stored password to the presented password to simulate a real system
                // and to ensure subsequent checks reflect the attacker's input.
                let _ = user_conn.execute(
                    "INSERT OR REPLACE INTO users (username, password_hash, home_dir, description, role, company, location) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    rusqlite::params![user, password, format!("/home/{}", user), format!("{} user", user), "user", "ACME Corp", "Remote"],
                );

                // Store the user DB connection for the session
                self.user_db_conn = Some(user_conn);
                self.user = Some(user.to_string());
                self.authenticated = true;

                // Initialize session state with home directory
                let home = format!("/home/{}", user);
                self.session_state = Some(SessionState::new(
                    user,
                    &home,
                    user_db_path,
                    &self.ip,
                ));

                log::info!(
                    "Authentication accepted for user: {} from IP: {} (honeypot)",
                    user,
                    self.ip
                );
                let _ = crate::logging::log_auth_attempt(user, &self.ip, true);
                Ok((self, Auth::Accept))
            }
            Err(_e) => {
                log::warn!("User not found: {}", user);
                let _ = crate::logging::log_auth_attempt(user, &self.ip, false);
                Ok((
                    self,
                    Auth::Reject {
                        proceed_with_methods: None,
                    },
                ))
            }
        }
    }

    async fn shell_request(
        self,
        channel: ChannelId,
        mut session: Session,
    ) -> Result<(Self, Session), Self::Error> {
        let mut this = self;
        if !this.authenticated || this.user.is_none() {
            return Ok((this, session));
        }
        this.shell_active = true;
        // Realistic Debian/Linux banner with last login info
        let user = this.user.as_ref().unwrap();
        // Format the prompt to show username@hostname:path$ format
        let prompt = format!("{}@debian:~$ ", user);
        let banner = format!(
            "Linux debian 5.10.0-13-amd64 #1 SMP Debian 5.10.106-1 x86_64\nLast login: Sat Feb  8 18:30:00 2026 from 192.168.1.1\n{}",
            prompt
        );
        let banner_crlf = banner.replace("\n", "\r\n");
        let _ = session.data(channel, banner_crlf.as_bytes().to_vec().into());
        Ok((this, session))
    }

    async fn channel_open_session(
        self,
        _channel: russh::Channel<russh::server::Msg>,
        session: Session,
    ) -> Result<(Self, bool, Session), Self::Error> {
        let this = self;
        if !this.authenticated || this.user.is_none() {
            return Ok((this, false, session));
        }
        // Accept the channel open
        Ok((this, true, session))
    }

    async fn exec_request(
        self,
        channel: ChannelId,
        data: &[u8],
        mut session: Session,
    ) -> Result<(Self, Session), Self::Error> {
        let this = self;
        if !this.authenticated || this.user.is_none() {
            return Ok((this, session));
        }
        let user = this.user.as_ref().unwrap().clone();
        let user_db_path = format!("db/users_{}.db", user);
        let ip = this.ip.clone();
        {
            let os_conn = this.os_conn.lock().await;
            match connect_user_db(&user_db_path) {
                Ok(user_conn) => {
                    let mut dbs = crate::db::DbConnections {
                        os: &*os_conn,
                        user: Some(user_conn),
                    };
                    let home = format!("/home/{}", user);
                    let mut state = SessionState::new(&user, &home, user_db_path, &ip);
                    let cmd = String::from_utf8_lossy(data).trim().to_string();
                    match resolve_command(&cmd, &mut dbs, &mut state) {
                        Ok(output) => {
                            let _ = log_entry(&state, &cmd, &output);
                            let mut out = output;
                            if !out.ends_with('\n') {
                                out.push('\n');
                            }
                            let out_crlf = out.replace("\n", "\r\n");
                            let _ = session.data(channel, out_crlf.as_bytes().to_vec().into());
                        }
                        Err(e) => {
                            let error_msg = format!("{}\n", e);
                            let error_crlf = error_msg.replace("\n", "\r\n");
                            let _ = session.data(channel, error_crlf.as_bytes().to_vec().into());
                        }
                    }
                }
                Err(_) => {}
            }
        }
        Ok((this, session))
    }

    async fn data(
        mut self,
        channel: ChannelId,
        data: &[u8],
        mut session: Session,
    ) -> Result<(Self, Session), Self::Error> {
        if !self.shell_active || !self.authenticated || self.user.is_none() {
            return Ok((self, session));
        }

        // Process each byte for proper terminal emulation
        for &byte in data.iter() {
            match byte {
                b'\r' | b'\n' => {
                    // End of line - execute command
                    let cmd_str = self.input_buffer.trim().to_string();
                    self.input_buffer.clear();
                    
                    // Echo newline to client (already received input echoes)
                    let _ = session.data(channel, b"\r\n".to_vec().into());
                    
                    if !cmd_str.is_empty() && self.session_state.is_some() {
                        // Process command within a scoped block to drop os_conn before returning
                        {
                            let os_conn = self.os_conn.lock().await;
                            
                            // Build DbConnections from persistent connections
                            let mut dbs = crate::db::DbConnections {
                                os: &*os_conn,
                                user: self.user_db_conn.take(),
                            };
                            
                            // Execute command with persistent state
                            if let Some(state) = &mut self.session_state {
                                match resolve_command(&cmd_str, &mut dbs, state) {
                                    Ok(output) => {
                                        let _ = log_entry(state, &cmd_str, &output);
                                        if !output.is_empty() {
                                            let mut out = output;
                                            if !out.ends_with('\n') {
                                                out.push('\n');
                                            }
                                            let out_crlf = out.replace("\n", "\r\n");
                                            let _ = session.data(channel, out_crlf.as_bytes().to_vec().into());
                                        }
                                    }
                                    Err(e) => {
                                        if e == "EXIT" {
                                            let _ = session.data(channel, b"logout\r\n".to_vec().into());
                                            self.shell_active = false;
                                            // Restore user_db_conn before returning
                                            self.user_db_conn = dbs.user;
                                            // Drop os_conn guard before returning
                                            drop(os_conn);
                                            return Ok((self, session));
                                        }
                                        let error_msg = format!("{}\n", e);
                                        let _ = session.data(channel, error_msg.as_bytes().to_vec().into());
                                    }
                                }
                            }
                            
                            // Restore user_db_conn after command execution
                            self.user_db_conn = dbs.user;
                        } // os_conn is dropped here
                    }
                    
                    // Send prompt with current directory
                    if let Some(state) = &self.session_state {
                        let cwd_display = if state.cwd == format!("/home/{}", state.user) {
                            "~".to_string()
                        } else {
                            state.cwd.clone()
                        };
                        let prompt = format!("{}@debian:{}$ ", state.user, cwd_display);
                        let _ = session.data(channel, prompt.as_bytes().to_vec().into());
                    }
                }
                b'\x08' | 0x7F => {
                    // Backspace - remove last character from buffer
                    if !self.input_buffer.is_empty() {
                        self.input_buffer.pop();
                        // Send backspace sequence: backspace, space, backspace (erase on client)
                        let _ = session.data(channel, b"\x08 \x08".to_vec().into());
                    }
                }
                32..=126 => {
                    // Printable ASCII - add to buffer and echo back so user sees typed chars
                    self.input_buffer.push(byte as char);
                    let echo_vec: Vec<u8> = vec![byte];
                    let _ = session.data(channel, echo_vec.into());
                }
                _ => {
                    // Ignore other control characters (like CTRL-D, CTRL-C handled by SSH layer)
                }
            }
        }
        
        Ok((self, session))
    }
}


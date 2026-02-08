pub struct SessionState {
    pub user: String,
    pub cwd: String,
    pub history: Vec<String>,
    pub user_db_path: String,
    pub ip_address: String,
}

impl SessionState {
    pub fn new(user: &str, home: &str, db_path: String, ip: &str) -> Self {
        Self {
            user: user.to_string(),
            cwd: home.to_string(),
            history: Vec::new(),
            user_db_path: db_path,
            ip_address: ip.to_string(),
        }
    }

    pub fn add_to_history(&mut self, cmd: &str) {
        self.history.push(cmd.to_string());
    }
}

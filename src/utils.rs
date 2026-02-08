use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub fn get_timestamp() -> String {
    Utc::now().to_rfc3339()
}

pub fn compute_hmac(data: &[u8], secret: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC creation failed");
    mac.update(data);
    let signature = mac.finalize();
    format!("{:x}", signature.into_bytes())
}

pub fn safe_string(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '/')
        .collect()
}

pub fn normalize_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }

    // Ensure single slashes
    let parts: Vec<&str> = path.split('/').collect();
    let mut stack: Vec<&str> = Vec::new();

    // If path starts with '/', keep track to produce absolute path
    let is_absolute = path.starts_with('/');

    for part in parts.iter() {
        let p = *part;
        if p.is_empty() || p == "." {
            continue;
        }
        if p == ".." {
            if !stack.is_empty() && stack[stack.len() - 1] != ".." {
                // Pop if we have a regular component
                stack.pop();
            } else if is_absolute && stack.is_empty() {
                // For absolute paths, don't go above root
                continue;
            } else {
                // For relative paths or when stack only has .., accumulate ..
                stack.push("..");
            }
        } else {
            stack.push(p);
        }
    }

    let mut result = String::new();
    if is_absolute {
        result.push('/');
    }

    result.push_str(&stack.join("/"));

    // Normalize empty result to root
    if result.is_empty() {
        result = "/".to_string();
    }

    // Remove trailing slash except root
    if result.len() > 1 && result.ends_with('/') {
        result.pop();
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_path() {
        assert_eq!(normalize_path("//home//alice"), "/home/alice");
        assert_eq!(normalize_path("/home/"), "/home");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path("/home/alice/.."), "/home");
        assert_eq!(normalize_path("/home/alice/../.."), "/");
        assert_eq!(normalize_path("/home/alice/../../etc"), "/etc");
        assert_eq!(normalize_path("home/alice/.."), "home");
        assert_eq!(normalize_path("../.."), "../..");
        assert_eq!(normalize_path("/../.."), "/");
    }
}

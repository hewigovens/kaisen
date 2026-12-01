use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct TailscaleConfig {
    pub name: String,
    pub auth_key: Option<String>,
    pub state_dir: PathBuf,
    pub hostname: Option<String>,
    pub ephemeral: bool,
}

impl TailscaleConfig {
    pub fn new(state_dir: impl Into<PathBuf>, auth_key: Option<String>) -> Self {
        Self {
            name: "tailscale-rs".to_string(),
            auth_key,
            state_dir: state_dir.into(),
            hostname: Some("kaisen".to_string()),
            ephemeral: false,
        }
    }
}

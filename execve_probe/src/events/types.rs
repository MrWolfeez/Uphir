use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct EdrEventJson {
    pub timestamp: String,
    pub timestamp_ns: u64,
    pub event_type: String,
    pub category: String,
    pub process: ProcessInfo,
    pub metadata: EventMetadata,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub user: String,
    pub uid: u32,
    pub command: String,
    pub executable: String,
    // 🆕 Phase 2.2.1 - Prêt pour les arguments
    pub full_command: Option<String>,
    pub args: Option<Vec<String>>,
    pub args_truncated: Option<bool>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct EventMetadata {
    pub emoji: String,
    pub description: String,
    pub risk_level: u8,
    pub tags: Vec<String>,
}

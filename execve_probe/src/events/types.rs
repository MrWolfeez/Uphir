use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct EdrEventJson {
    pub timestamp: String,
    pub timestamp_ns: Option<u64>,
    pub event_type: String,
    pub category: String,
    pub source: String,
    pub process: ProcessInfo,
    pub metadata: EventMetadata,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub user: Option<String>,
    pub uid: u32,
    pub command: String,
    pub comm_before_exec: Option<String>,
    pub executable: String,
    pub full_command: Option<String>,
    pub args: Option<Vec<String>>,
    pub args_truncated: Option<bool>,
    pub filename_truncated: Option<bool>,
    pub capture_error: Option<bool>,
    pub exec_succeeded: Option<bool>,
    pub syscall_result: Option<i64>,
    pub errno: Option<i64>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct EventMetadata {
    pub emoji: String,
    pub description: String,
    pub risk_level: u8,
    pub tags: Vec<String>,
    pub event_abi_version: Option<u16>,
    pub event_size_bytes: Option<usize>,
    pub capture: Option<CaptureMetadata>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct CaptureMetadata {
    pub capture_flags: u32,
    pub captured_args_bytes: usize,
    pub captured_args_count: usize,
}

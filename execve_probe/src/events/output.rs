use std::time::{SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use serde_json;

use crate::{
    events::types::{EdrEventJson, EventMetadata, ProcessInfo},
    utils::proc_fs::{
        extract_status_field, get_process_command_info, get_username_from_uid, read_proc_file,
    },
};

pub fn output_json_event(pid: u32, category: &str) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();

    let timestamp_ns = now.as_nanos() as u64;
    let dt_utc = Timestamp::new(now.as_secs() as i64, now.subsec_nanos() as i32).unwrap();

    let process_info = build_process_info(pid);
    let metadata = get_category_metadata(category);

    let event = EdrEventJson {
        timestamp: dt_utc.to_string(),
        timestamp_ns,
        event_type: "execve".to_string(),
        category: category.to_string(),
        process: process_info,
        metadata,
    };

    if let Ok(json_str) = serde_json::to_string(&event) {
        println!("{}", json_str);
    }
}

fn build_process_info(pid: u32) -> ProcessInfo {
    // 🆕 Phase 2.2.1 - Utiliser le parser d'arguments
    let (command_name, full_command, args, args_truncated) = get_process_command_info(pid);

    let status = read_proc_file(pid, "status").unwrap_or_default();
    let ppid = extract_status_field(&status, "PPid:").unwrap_or(0);
    let uid = extract_status_field(&status, "Uid:").unwrap_or(0);

    let username = get_username_from_uid(uid);

    let exe_path = std::fs::read_link(format!("/proc/{}/exe", pid))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    ProcessInfo {
        pid,
        ppid,
        user: username,
        uid,
        command: command_name, // 🆕 Nom de commande clean
        executable: exe_path,
        // 🆕 Phase 2.2.1 - Arguments complets
        full_command: Some(full_command),
        args: Some(args),
        args_truncated: Some(args_truncated),
    }
}

pub fn get_category_metadata(category: &str) -> EventMetadata {
    match category {
        "USER_CMD" => EventMetadata {
            emoji: "👤".to_string(),
            description: "User command execution".to_string(),
            risk_level: 20,
            tags: vec!["user".to_string(), "interactive".to_string()],
        },
        "DEV_TOOL" => EventMetadata {
            emoji: "🛠️".to_string(),
            description: "Development tool execution".to_string(),
            risk_level: 30,
            tags: vec!["development".to_string(), "tool".to_string()],
        },
        "NET_TOOL" => EventMetadata {
            emoji: "🌐".to_string(),
            description: "Network tool execution".to_string(),
            risk_level: 60,
            tags: vec!["network".to_string(), "security".to_string()],
        },
        "ROOT_PROC" => EventMetadata {
            emoji: "🔴".to_string(),
            description: "Root process execution".to_string(),
            risk_level: 80,
            tags: vec!["privileged".to_string(), "system".to_string()],
        },
        "PRIV_ESC" => EventMetadata {
            emoji: "🔐".to_string(),
            description: "Privilege escalation attempt".to_string(),
            risk_level: 90,
            tags: vec![
                "privilege".to_string(),
                "escalation".to_string(),
                "security".to_string(),
            ],
        },
        "EDITOR" => EventMetadata {
            emoji: "📝".to_string(),
            description: "Text editor execution".to_string(),
            risk_level: 10,
            tags: vec!["editor".to_string(), "text".to_string()],
        },
        "BROWSER" => EventMetadata {
            emoji: "🌍".to_string(),
            description: "Web browser execution".to_string(),
            risk_level: 25,
            tags: vec!["browser".to_string(), "web".to_string()],
        },
        "SYS_UTIL" => EventMetadata {
            emoji: "⚙️".to_string(),
            description: "System utility execution".to_string(),
            risk_level: 40,
            tags: vec!["system".to_string(), "utility".to_string()],
        },
        _ => EventMetadata {
            emoji: "🎯".to_string(),
            description: "Generic process execution".to_string(),
            risk_level: 50,
            tags: vec!["generic".to_string()],
        },
    }
}

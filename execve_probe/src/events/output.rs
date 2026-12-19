use std::{fs, io};

use jiff::Timestamp;

use crate::{
    events::types::{EdrEventJson, EventMetadata, ProcessInfo},
    utils::proc_fs::{extract_status_field, parse_command_args},
};

pub fn format_proc_event_as_json(pid: u32, category: &str) -> io::Result<String> {
    let process = build_process_info(pid)?;
    let event = normalized_proc_event(Timestamp::now().to_string(), process, category);

    serde_json::to_string(&event).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn build_process_info(pid: u32) -> io::Result<ProcessInfo> {
    let process_dir = format!("/proc/{pid}");
    let cmdline_bytes = fs::read(format!("{process_dir}/cmdline"))?;
    let cmdline = String::from_utf8_lossy(&cmdline_bytes);
    let (command, full_command, args, args_truncated) = parse_command_args(&cmdline);

    let status = fs::read_to_string(format!("{process_dir}/status"))?;
    let uid = extract_status_field(&status, "Uid:").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("champ Uid manquant ou invalide dans {process_dir}/status"),
        )
    })?;
    let ppid = extract_status_field(&status, "PPid:").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("champ PPid manquant ou invalide dans {process_dir}/status"),
        )
    })?;
    let executable = fs::read_link(format!("{process_dir}/exe"))?
        .to_string_lossy()
        .into_owned();

    Ok(ProcessInfo {
        pid,
        ppid: Some(ppid),
        user: Some(crate::utils::proc_fs::get_username_from_uid(uid)),
        uid,
        command,
        comm_before_exec: None,
        executable,
        full_command: Some(full_command),
        args: Some(args),
        args_truncated: Some(args_truncated),
        filename_truncated: Some(false),
        capture_error: Some(false),
        exec_succeeded: None,
        syscall_result: None,
        errno: None,
    })
}

fn normalized_proc_event(timestamp: String, process: ProcessInfo, category: &str) -> EdrEventJson {
    let mut metadata = get_category_metadata(category);
    metadata.description = format!(
        "Process first observed by /proc polling; exact execve time and result are unavailable. {}",
        metadata.description
    );

    EdrEventJson {
        timestamp,
        timestamp_ns: None,
        event_type: "process_observed".to_string(),
        category: category.to_string(),
        source: "proc_fallback".to_string(),
        process,
        metadata,
    }
}

pub fn get_category_metadata(category: &str) -> EventMetadata {
    let (emoji, description, risk_level, tags) = match category {
        "USER_CMD" => (
            "👤",
            "User command execution",
            20,
            vec!["user", "interactive"],
        ),
        "DEV_TOOL" => (
            "🛠️",
            "Development tool execution",
            30,
            vec!["development", "tool"],
        ),
        "NET_TOOL" => (
            "🌐",
            "Network tool execution",
            60,
            vec!["network", "security"],
        ),
        "ROOT_PROC" => (
            "🔴",
            "Root process execution",
            80,
            vec!["privileged", "system"],
        ),
        "PRIV_ESC" => (
            "🔐",
            "Privilege escalation attempt",
            90,
            vec!["privilege", "escalation", "security"],
        ),
        "EDITOR" => ("📝", "Text editor execution", 10, vec!["editor", "text"]),
        "BROWSER" => ("🌍", "Web browser execution", 25, vec!["browser", "web"]),
        "SYS_UTIL" => (
            "⚙️",
            "System utility execution",
            40,
            vec!["system", "utility"],
        ),
        _ => ("🎯", "Generic process execution", 50, vec!["generic"]),
    };

    EventMetadata {
        emoji: emoji.to_string(),
        description: description.to_string(),
        risk_level,
        tags: tags.into_iter().map(str::to_string).collect(),
        event_abi_version: None,
        event_size_bytes: None,
        capture: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_event_uses_the_dashboard_event_envelope_and_marks_unavailable_ebpf_data() {
        let process = ProcessInfo {
            pid: 321,
            ppid: Some(12),
            user: Some("tester".to_string()),
            uid: 1000,
            command: "echo".to_string(),
            comm_before_exec: None,
            executable: "/usr/bin/echo".to_string(),
            full_command: Some("echo hello world".to_string()),
            args: Some(vec!["hello world".to_string()]),
            args_truncated: Some(false),
            filename_truncated: Some(false),
            capture_error: Some(false),
            exec_succeeded: None,
            syscall_result: None,
            errno: None,
        };
        let event = normalized_proc_event("2026-12-19T12:00:00Z".to_string(), process, "USER_CMD");
        let value = serde_json::to_value(event).unwrap();

        assert_eq!(value["event_type"], "process_observed");
        assert_eq!(value["source"], "proc_fallback");
        for field in [
            "timestamp",
            "timestamp_ns",
            "event_type",
            "category",
            "source",
            "process",
            "metadata",
        ] {
            assert!(value.get(field).is_some(), "missing envelope field {field}");
        }
        assert_eq!(value["process"]["pid"], 321);
        assert_eq!(value["process"]["command"], "echo");
        assert_eq!(value["process"]["executable"], "/usr/bin/echo");
        assert_eq!(value["process"]["args"][0], "hello world");
        for field in [
            "pid",
            "ppid",
            "user",
            "uid",
            "command",
            "comm_before_exec",
            "executable",
            "full_command",
            "args",
            "args_truncated",
            "filename_truncated",
            "capture_error",
            "exec_succeeded",
            "syscall_result",
            "errno",
        ] {
            assert!(
                value["process"].get(field).is_some(),
                "missing process field {field}"
            );
        }
        assert!(value["timestamp_ns"].is_null());
        assert!(value["process"]["exec_succeeded"].is_null());
        assert!(value["metadata"]["event_abi_version"].is_null());
        assert!(value["metadata"]["capture"].is_null());
        assert!(value["metadata"]["description"]
            .as_str()
            .unwrap()
            .contains("first observed by /proc polling"));
    }
}

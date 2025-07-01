use anyhow::Result;
use aya::{include_bytes_aligned, Ebpf};
use aya::programs::TracePoint;
use tokio::signal;
use std::fs;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};
use chrono::{TimeZone, Utc};
use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Debug)]
struct EdrEventJson {
    timestamp: String,
    timestamp_ns: u64,
    event_type: String,
    category: String,
    process: ProcessInfo,
    metadata: EventMetadata,
}

#[derive(Serialize, Deserialize, Debug)]
struct ProcessInfo {
    pid: u32,
    ppid: u32,
    user: String,
    uid: u32,
    command: String,
    executable: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct EventMetadata {
    emoji: String,
    description: String,
    risk_level: u8,  // 0-100
    tags: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    eprintln!("🎯 EDR Probe v2.1.4 - Format JSON structuré !");

    let mut bpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/debug/libexecve_probe_ebpf.so"
    ))?;

    let program: &mut TracePoint = bpf.program_mut("execve_probe").unwrap().try_into()?;
    program.load()?;
    program.attach("syscalls", "sys_enter_execve")?;

    eprintln!("✅ Tracepoint attaché - Sortie JSON activée");
    eprintln!("📊 Format : JSON Lines (un objet JSON par ligne)");
    eprintln!("🔧 Usage : ./execve_probe | jq . (pour pretty-print)");
    eprintln!("⏹️  Ctrl-C pour arrêter");

    let mut known_pids = get_current_pids();
    let mut filtered_count = 0;
    let mut shown_count = 0;

    loop {
        if tokio::select! {
            _ = signal::ctrl_c() => true,
            _ = tokio::time::sleep(tokio::time::Duration::from_millis(500)) => {
                let current_pids = get_current_pids();
                for pid in &current_pids {
                    if !known_pids.contains(pid) {
                        let (should_show, category) = should_show_process(*pid);
                        if should_show {
                            shown_count += 1;
                            output_json_event(*pid, &category);
                        } else {
                            filtered_count += 1;
                        }
                    }
                }
                known_pids = current_pids;
                false
            }
        } {
            break;
        }
    }

    // Statistiques finales en JSON
    let stats = serde_json::json!({
        "event_type": "statistics",
        "timestamp": Utc::now().to_rfc3339(),
        "summary": {
            "events_shown": shown_count,
            "events_filtered": filtered_count,
            "total_events": shown_count + filtered_count
        }
    });
    println!("{}", stats);
    
    Ok(())
}

// Sortie d'un événement au format JSON
fn output_json_event(pid: u32, category: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap();
    
    let timestamp_ns = now.as_nanos() as u64;
    let dt_utc = Utc.timestamp_opt(now.as_secs() as i64, now.subsec_nanos()).unwrap();
    
    let cmdline = read_proc_file(pid, "cmdline")
        .map(|s| s.replace('\0', " "))
        .unwrap_or_else(|| "unknown".to_string());
    
    let status = read_proc_file(pid, "status").unwrap_or_default();
    let ppid = extract_status_field(&status, "PPid:").unwrap_or(0);
    let uid = extract_status_field(&status, "Uid:").unwrap_or(0);
    
    let username = get_username_from_uid(uid);
    
    let exe_path = fs::read_link(format!("/proc/{}/exe", pid))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    // Métadonnées enrichies selon la catégorie
    let metadata = get_category_metadata(category);
    
    let event = EdrEventJson {
        timestamp: dt_utc.to_rfc3339(),
        timestamp_ns,
        event_type: "execve".to_string(),
        category: category.to_string(),
        process: ProcessInfo {
            pid,
            ppid,
            user: username,
            uid,
            command: cmdline.trim().to_string(),
            executable: exe_path,
        },
        metadata,
    };

    // Sortie JSON Lines (un objet par ligne)
    if let Ok(json_str) = serde_json::to_string(&event) {
        println!("{}", json_str);
    }
}

// Métadonnées par catégorie
fn get_category_metadata(category: &str) -> EventMetadata {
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
            tags: vec!["privilege".to_string(), "escalation".to_string(), "security".to_string()],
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

// ARCHITECTURE SÉPARÉE : Filtrage puis Classification (identique à 2.1.3)
fn should_show_process(pid: u32) -> (bool, String) {
    let cmdline = read_proc_file(pid, "cmdline")
        .map(|s| s.replace('\0', " "))
        .unwrap_or_default();
    
    let exe_path = fs::read_link(format!("/proc/{}/exe", pid))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    // ÉTAPE 1: FILTRAGE ANTI-SPAM
    if should_filter_as_spam(&cmdline, &exe_path) {
        return (false, "filtered".to_string());
    }

    // ÉTAPE 2: CLASSIFICATION
    let category = classify_process(pid, &cmdline, &exe_path);
    (true, category)
}

// Fonctions de filtrage et classification (identiques à 2.1.3)
fn should_filter_as_spam(cmdline: &str, exe_path: &str) -> bool {
    if cmdline.contains("/usr/share/code/resources") {
        return true;
    }
    if cmdline.contains("chrome --type=renderer") {
        return true;
    }
    if exe_path.ends_with("/sleep") && cmdline.starts_with("sleep ") {
        return true;
    }
    if exe_path.ends_with("/zsh") && cmdline.trim() == "zsh" {
        return true;
    }
    false
}

fn classify_process(pid: u32, _cmdline: &str, exe_path: &str) -> String {
    let status = read_proc_file(pid, "status").unwrap_or_default();
    let uid = extract_status_field(&status, "Uid:").unwrap_or(999999);
    
    if uid == 0 && !exe_path.is_empty() && !exe_path.contains("unknown") {
        return "ROOT_PROC".to_string();
    }
    
    if exe_path.starts_with("/usr/bin/") || exe_path.starts_with("/bin/") {
        return classify_system_binary(exe_path);
    }
    
    if exe_path.starts_with("/home/") || exe_path.starts_with("/opt/") {
        return classify_user_binary(exe_path);
    }
    
    if is_shell_process(exe_path) {
        return "SHELL_PROC".to_string();
    }
    
    if exe_path.is_empty() || exe_path.contains("unknown") {
        return "UNKNOWN_PROC".to_string();
    }
    
    "OTHER_PROC".to_string()
}

fn classify_system_binary(exe_path: &str) -> String {
    let binary_name = exe_path.split('/').last().unwrap_or("");
    
    match binary_name {
        "git" | "docker" | "npm" | "cargo" | "python" | "node" | "rustc" => "DEV_TOOL".to_string(),
        "ssh" | "curl" | "wget" | "nc" | "nmap" | "ping" | "telnet" => "NET_TOOL".to_string(),
        "sudo" | "su" | "pkexec" => "PRIV_ESC".to_string(),
        "ls" | "cat" | "ps" | "grep" | "find" | "tail" | "head" | "less" | "more" => "USER_CMD".to_string(),
        "nano" | "vim" | "emacs" | "code" => "EDITOR".to_string(),
        "which" | "whereis" | "lsof" | "strace" | "whoami" | "pwd" => "SYS_UTIL".to_string(),
        _ => "SYS_BIN".to_string(),
    }
}

fn classify_user_binary(exe_path: &str) -> String {
    if exe_path.contains("chrome") || exe_path.contains("firefox") {
        return "BROWSER".to_string();
    }
    if exe_path.contains("terminal") || exe_path.contains("gnome") {
        return "GUI_APP".to_string();
    }
    "USER_BIN".to_string()
}

fn is_shell_process(exe_path: &str) -> bool {
    let binary_name = exe_path.split('/').last().unwrap_or("");
    matches!(binary_name, "bash" | "zsh" | "sh" | "dash" | "fish")
}

// Fonctions utilitaires (identiques)
fn get_username_from_uid(uid: u32) -> String {
    if let Ok(output) = process::Command::new("getent")
        .args(&["passwd", &uid.to_string()])
        .output() {
        if output.status.success() {
            let result = String::from_utf8_lossy(&output.stdout);
            if let Some(username) = result.split(':').next() {
                if !username.is_empty() {
                    return username.to_string();
                }
            }
        }
    }
    format!("uid_{}", uid)
}

fn read_proc_file(pid: u32, file: &str) -> Option<String> {
    fs::read_to_string(format!("/proc/{}/{}", pid, file))
        .ok()
        .map(|s| s.trim().to_string())
}

fn extract_status_field(status: &str, field: &str) -> Option<u32> {
    status.lines()
        .find(|line| line.starts_with(field))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn get_current_pids() -> Vec<u32> {
    fs::read_dir("/proc")
        .unwrap_or_else(|_| fs::read_dir("/proc").unwrap())
        .filter_map(|entry| {
            entry.ok()?.file_name().to_string_lossy().parse::<u32>().ok()
        })
        .collect()
}
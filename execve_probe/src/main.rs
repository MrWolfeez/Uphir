use anyhow::Result;
use aya::{include_bytes_aligned, Ebpf};
use aya::programs::TracePoint;
use tokio::signal;
use std::fs;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};
use chrono::{Local, TimeZone};

#[tokio::main]
async fn main() -> Result<()> {
    println!("🎯 EDR Probe v2.1.3 - Architecture filtrage/classification intelligente !");

    let mut bpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/debug/libexecve_probe_ebpf.so"
    ))?;

    let program: &mut TracePoint = bpf.program_mut("execve_probe").unwrap().try_into()?;
    program.load()?;
    program.attach("syscalls", "sys_enter_execve")?;

    println!("✅ Tracepoint attaché - Surveillance intelligente active");
    println!("📊 Filtrage : Anti-spam léger + Classification automatique");
    println!("🔍 Catégories : USER_CMD, DEV_TOOL, NET_TOOL, ROOT_PROC, etc.");
    println!("⏹️  Ctrl-C pour arrêter");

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
                        let (should_show, event_type) = should_show_process(*pid);
                        if should_show {
                            shown_count += 1;
                            print_filtered_process_info(*pid, &event_type);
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

    println!("🛑 Probe arrêtée. {} événements affichés, {} filtrés", shown_count, filtered_count);
    Ok(())
}

// ARCHITECTURE SÉPARÉE : Filtrage puis Classification
fn should_show_process(pid: u32) -> (bool, String) {
    let cmdline = read_proc_file(pid, "cmdline")
        .map(|s| s.replace('\0', " "))
        .unwrap_or_default();
    
    let exe_path = fs::read_link(format!("/proc/{}/exe", pid))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    // DEBUG: Afficher tout ce qui contient nos commandes cibles
    if cmdline.contains("ls") || exe_path.contains("ls") ||
       cmdline.contains("cat") || exe_path.contains("cat") ||
       cmdline.contains("whoami") || exe_path.contains("whoami") ||
       cmdline.contains("pwd") || exe_path.contains("pwd") {
        eprintln!("🔍 DEBUG: Trouvé PID:{} CMD:'{}' EXE:'{}'", pid, cmdline, exe_path);
    }

    // ÉTAPE 1: FILTRAGE ANTI-SPAM (décision show/hide)
    if should_filter_as_spam(&cmdline, &exe_path) {
        // DEBUG: Montrer ce qui est filtré comme spam
        if cmdline.contains("ls") || cmdline.contains("cat") || cmdline.contains("whoami") {
            eprintln!("⚠️ DEBUG: FILTRÉ comme spam - PID:{} CMD:'{}' EXE:'{}'", pid, cmdline, exe_path);
        }
        return (false, "filtered".to_string());
    }

    // ÉTAPE 2: CLASSIFICATION de ce qui passe le filtre
    let category = classify_process(pid, &cmdline, &exe_path);
    
    // DEBUG: Montrer la classification finale
    if cmdline.contains("ls") || cmdline.contains("cat") || cmdline.contains("whoami") {
        eprintln!("✅ DEBUG: CLASSÉ comme '{}' - PID:{} CMD:'{}' EXE:'{}'", category, pid, cmdline, exe_path);
    }
    
    (true, category)
}

// FILTRAGE PUR - Éliminer seulement le vrai spam/bruit
fn should_filter_as_spam(cmdline: &str, exe_path: &str) -> bool {
    // Spam VS Code répétitif
    if cmdline.contains("/usr/share/code/resources") {
        return true;
    }
    
    // Spam Chrome renderer
    if cmdline.contains("chrome --type=renderer") {
        return true;
    }
    
    // Sleep courts répétitifs
    if exe_path.ends_with("/sleep") && cmdline.starts_with("sleep ") {
        return true;
    }
    
    // Processus zsh en chaîne (trop verbeux)
    if exe_path.ends_with("/zsh") && cmdline.trim() == "zsh" {
        return true;
    }
    
    false // Tout le reste passe
}

// CLASSIFICATION INTELLIGENTE - Catégoriser par métadonnées système
fn classify_process(pid: u32, _cmdline: &str, exe_path: &str) -> String {
    let status = read_proc_file(pid, "status").unwrap_or_default();
    let uid = extract_status_field(&status, "Uid:").unwrap_or(999999);
    
    // 1. Classification par privilèges
    if uid == 0 && !exe_path.is_empty() && !exe_path.contains("unknown") {
        return "ROOT_PROC".to_string();
    }
    
    // 2. Classification par localisation système
    if exe_path.starts_with("/usr/bin/") || exe_path.starts_with("/bin/") {
        return classify_system_binary(exe_path);
    }
    
    // 3. Classification par localisation utilisateur
    if exe_path.starts_with("/home/") || exe_path.starts_with("/opt/") {
        return classify_user_binary(exe_path);
    }
    
    // 4. Classification par processus shell/système
    if is_shell_process(exe_path) {
        return "SHELL_PROC".to_string();
    }
    
    // 5. Processus sans path clair
    if exe_path.is_empty() || exe_path.contains("unknown") {
        return "UNKNOWN_PROC".to_string();
    }
    
    "OTHER_PROC".to_string()
}

// Classification des binaires système (/usr/bin, /bin)
fn classify_system_binary(exe_path: &str) -> String {
    let binary_name = exe_path.split('/').last().unwrap_or("");
    
    match binary_name {
        // Outils de développement
        "git" | "docker" | "npm" | "cargo" | "python" | "node" | "rustc" => "DEV_TOOL".to_string(),
        
        // Outils réseau/sécurité
        "ssh" | "curl" | "wget" | "nc" | "nmap" | "ping" | "telnet" => "NET_TOOL".to_string(),
        
        // Élévation de privilèges
        "sudo" | "su" | "pkexec" => "PRIV_ESC".to_string(),
        
        // Commandes utilisateur courantes
        "ls" | "cat" | "ps" | "grep" | "find" | "tail" | "head" | "less" | "more" => "USER_CMD".to_string(),
        
        // Éditeurs
        "nano" | "vim" | "emacs" | "code" => "EDITOR".to_string(),
        
        // Utilitaires système
        "which" | "whereis" | "lsof" | "strace" | "whoami" | "pwd" => "SYS_UTIL".to_string(),
        
        _ => "SYS_BIN".to_string() // Binaire système non catégorisé
    }
}

// Classification des binaires utilisateur
fn classify_user_binary(exe_path: &str) -> String {
    if exe_path.contains("chrome") || exe_path.contains("firefox") {
        return "BROWSER".to_string();
    }
    
    if exe_path.contains("terminal") || exe_path.contains("gnome") {
        return "GUI_APP".to_string();
    }
    
    "USER_BIN".to_string()
}

// Détection des processus shell
fn is_shell_process(exe_path: &str) -> bool {
    let binary_name = exe_path.split('/').last().unwrap_or("");
    matches!(binary_name, "bash" | "zsh" | "sh" | "dash" | "fish")
}

// Affichage avec émojis selon la catégorie
fn print_filtered_process_info(pid: u32, event_type: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    let dt = Local.timestamp_opt(now as i64, 0).unwrap();
    let formatted_time = dt.format("%H:%M:%S").to_string();
    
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

    // Émojis par catégorie
    let emoji = match event_type {
        "USER_CMD" => "👤",
        "ROOT_PROC" => "🔴",
        "DEV_TOOL" => "🛠️",
        "NET_TOOL" => "🌐",
        "PRIV_ESC" => "🔐",
        "EDITOR" => "📝",
        "SYS_UTIL" => "⚙️",
        "BROWSER" => "🌍",
        "GUI_APP" => "🖥️",
        "SHELL_PROC" => "💻",
        _ => "🎯"
    };

    println!("{} {} | PID:{} | PPID:{} | USER:{} | CMD:'{}' | EXE:'{}'", 
             emoji,
             formatted_time,
             pid, ppid, 
             username,
             cmdline.chars().take(50).collect::<String>(), 
             exe_path.chars().take(30).collect::<String>());
}

// Fonctions utilitaires (inchangées)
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
use crate::utils::proc_fs::{read_proc_file, extract_status_field};

pub fn classify_process(pid: u32, _cmdline: &str, exe_path: &str) -> String {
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
use std::fs;
use crate::process::classify::classify_process;
use crate::utils::proc_fs::read_proc_file;

pub fn should_show_process(pid: u32) -> (bool, String) {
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
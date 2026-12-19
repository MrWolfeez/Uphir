use std::{fs, io};

use crate::process::classify::classify_process;

pub fn should_show_process(pid: u32) -> io::Result<(bool, String)> {
    let cmdline =
        String::from_utf8_lossy(&fs::read(format!("/proc/{pid}/cmdline"))?).replace('\0', " ");

    let exe_path = match fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(path) => path.to_string_lossy().to_string(),
        // Kernel threads have no executable link; short-lived processes also
        // disappear between the directory scan and this read.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((false, "unavailable".to_string()));
        }
        Err(error) => return Err(error),
    };

    // ÉTAPE 1: FILTRAGE ANTI-SPAM
    if should_filter_as_spam(&cmdline, &exe_path) {
        return Ok((false, "filtered".to_string()));
    }

    // ÉTAPE 2: CLASSIFICATION
    let category = classify_process(pid, &cmdline, &exe_path);
    Ok((true, category))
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

use std::{fs, process};

const MAX_ARGS_LENGTH: usize = 4096;
const MAX_SINGLE_ARG_LENGTH: usize = 512;

pub fn read_proc_file(pid: u32, file: &str) -> Option<String> {
    fs::read_to_string(format!("/proc/{}/{}", pid, file))
        .ok()
        .map(|s| s.trim().to_string())
}

pub fn extract_status_field(status: &str, field: &str) -> Option<u32> {
    status
        .lines()
        .find(|line| line.starts_with(field))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

pub fn get_username_from_uid(uid: u32) -> String {
    let uid = uid.to_string();
    if let Ok(output) = process::Command::new("getent")
        .args(["passwd", uid.as_str()])
        .output()
    {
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

pub fn parse_command_args(cmdline: &str) -> (String, String, Vec<String>, bool) {
    let cleaned_cmdline = cmdline.replace('\0', " ");
    let full_command = cleaned_cmdline.trim().to_string();

    if full_command.is_empty() {
        return ("unknown".to_string(), "unknown".to_string(), vec![], false);
    }

    let (working_cmdline, is_truncated) = if full_command.len() > MAX_ARGS_LENGTH {
        (
            prefix_at_char_boundary(&full_command, MAX_ARGS_LENGTH),
            true,
        )
    } else {
        (full_command.as_str(), false)
    };

    let args = smart_parse_args(working_cmdline);

    let command_name = args
        .first()
        .map(|s| s.rsplit('/').next().unwrap_or(s))
        .unwrap_or("unknown")
        .to_string();

    let args_only: Vec<String> = if args.len() > 1 {
        args[1..].to_vec()
    } else {
        vec![]
    };

    (command_name, full_command, args_only, is_truncated)
}

fn smart_parse_args(cmdline: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current_arg = String::new();
    let mut in_quotes = false;
    let mut quote_char = ' ';
    let mut chars = cmdline.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' | '\'' if !in_quotes => {
                in_quotes = true;
                quote_char = ch;
            }
            '"' | '\'' if in_quotes && ch == quote_char => {
                in_quotes = false;
            }
            ' ' | '\t' if !in_quotes => {
                if !current_arg.is_empty() {
                    if current_arg.len() > MAX_SINGLE_ARG_LENGTH {
                        truncate_argument(&mut current_arg);
                    }
                    args.push(current_arg.clone());
                    current_arg.clear();
                }
            }
            '\\' if chars.peek().is_some() => {
                if let Some(next_ch) = chars.next() {
                    match next_ch {
                        'n' => current_arg.push('\n'),
                        't' => current_arg.push('\t'),
                        '\\' => current_arg.push('\\'),
                        '"' => current_arg.push('"'),
                        '\'' => current_arg.push('\''),
                        _ => {
                            current_arg.push('\\');
                            current_arg.push(next_ch);
                        }
                    }
                }
            }
            _ => current_arg.push(ch),
        }
    }

    if !current_arg.is_empty() {
        if current_arg.len() > MAX_SINGLE_ARG_LENGTH {
            truncate_argument(&mut current_arg);
        }
        args.push(current_arg);
    }

    if args.is_empty() && !cmdline.trim().is_empty() {
        args = cmdline.split_whitespace().map(|s| s.to_string()).collect();
    }

    args
}

fn prefix_at_char_boundary(value: &str, max_bytes: usize) -> &str {
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn truncate_argument(argument: &mut String) {
    let end = prefix_at_char_boundary(argument, MAX_SINGLE_ARG_LENGTH).len();
    argument.truncate(end);
    argument.push_str("...");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_truncation_respects_utf8_character_boundaries() {
        let argument = format!("{}é", "a".repeat(MAX_SINGLE_ARG_LENGTH - 1));
        let command = format!("cmd {argument}");

        let (_, _, args, truncated) = parse_command_args(&command);

        assert!(!truncated);
        assert!(args[0].ends_with("..."));
        assert!(args[0].is_char_boundary(args[0].len()));

        let long_command = format!("cmd {}é", "a".repeat(MAX_ARGS_LENGTH - 5));
        let (_, _, _, truncated) = parse_command_args(&long_command);
        assert!(truncated);
    }
}

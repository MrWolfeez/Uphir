use std::fs;

use jiff::Timestamp;
use serde_json;

use crate::{events::output::output_json_event, process::filter::should_show_process};

pub struct ProcessMonitor {
    known_pids: Vec<u32>,
    filtered_count: u32,
    shown_count: u32,
}

impl ProcessMonitor {
    pub fn new() -> Self {
        ProcessMonitor {
            known_pids: get_current_pids(),
            filtered_count: 0,
            shown_count: 0,
        }
    }

    pub fn check_new_processes(&mut self) {
        let current_pids = get_current_pids();

        for pid in &current_pids {
            if !self.known_pids.contains(pid) {
                let (should_show, category) = should_show_process(*pid);
                if should_show {
                    self.shown_count += 1;
                    output_json_event(*pid, &category);
                } else {
                    self.filtered_count += 1;
                }
            }
        }

        self.known_pids = current_pids;
    }

    pub fn print_final_stats(&self) {
        let stats = serde_json::json!({
            "event_type": "statistics",
            "timestamp": Timestamp::now().to_string(),
            "summary": {
                "events_shown": self.shown_count,
                "events_filtered": self.filtered_count,
                "total_events": self.shown_count + self.filtered_count
            }
        });
        println!("{}", stats);
    }
}

pub fn get_current_pids() -> Vec<u32> {
    fs::read_dir("/proc")
        .unwrap_or_else(|_| fs::read_dir("/proc").unwrap())
        .filter_map(|entry| {
            entry
                .ok()?
                .file_name()
                .to_string_lossy()
                .parse::<u32>()
                .ok()
        })
        .collect()
}

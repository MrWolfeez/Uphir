use std::{collections::HashSet, fs, io};

use jiff::Timestamp;
use serde_json;

use crate::{events::output::format_proc_event_as_json, process::filter::should_show_process};

pub struct ProcessMonitor {
    known_pids: HashSet<u32>,
    has_snapshot: bool,
    filtered_count: u32,
    shown_count: u32,
    failed_count: u32,
}

impl ProcessMonitor {
    pub fn new() -> Self {
        let (known_pids, has_snapshot) = match get_current_pids() {
            Ok(pids) => (pids, true),
            Err(error) => {
                eprintln!(
                    "⚠️ Lecture initiale de /proc impossible : {error}. Le premier scan réussi servira de référence."
                );
                (HashSet::new(), false)
            }
        };

        Self {
            known_pids,
            has_snapshot,
            filtered_count: 0,
            shown_count: 0,
            failed_count: 0,
        }
    }

    /// Return normalized JSON events for processes newly observed in `/proc`.
    /// A failed directory scan leaves the previous snapshot intact so the next
    /// poll can retry without duplicating already reported PIDs.
    pub fn check_new_processes(&mut self) -> io::Result<Vec<String>> {
        let current_pids = get_current_pids()?;

        if !self.has_snapshot {
            self.known_pids = current_pids;
            self.has_snapshot = true;
            return Ok(Vec::new());
        }

        let new_pids = newly_observed_pids(&self.known_pids, &current_pids);
        let mut next_known_pids: HashSet<_> = self
            .known_pids
            .intersection(&current_pids)
            .copied()
            .collect();
        let mut events = Vec::new();
        for pid in new_pids {
            match should_show_process(pid) {
                Ok((false, _)) => {
                    self.filtered_count += 1;
                    next_known_pids.insert(pid);
                }
                Ok((true, category)) => match format_proc_event_as_json(pid, &category) {
                    Ok(event) => {
                        self.shown_count += 1;
                        events.push(event);
                        next_known_pids.insert(pid);
                    }
                    // Retry a transient read or parse failure while the PID
                    // still exists; ordinary process exit races need no retry.
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => self.report_process_error(pid, error),
                },
                // A short-lived process may exit after the directory scan.
                // This is a normal race, not a malformed event.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => self.report_process_error(pid, error),
            }
        }

        self.known_pids = next_known_pids;
        Ok(events)
    }

    fn report_process_error(&mut self, pid: u32, error: io::Error) {
        self.failed_count += 1;
        eprintln!("⚠️ Événement /proc ignoré pour le PID {pid} : {error}");
    }

    pub fn print_final_stats(&self) {
        let stats = serde_json::json!({
            "event_type": "statistics",
            "timestamp": Timestamp::now().to_string(),
            "summary": {
                "events_shown": self.shown_count,
                "events_filtered": self.filtered_count,
                "events_failed": self.failed_count,
                "total_events": self.shown_count + self.filtered_count + self.failed_count
            }
        });
        println!("{}", stats);
    }
}

fn newly_observed_pids(known_pids: &HashSet<u32>, current_pids: &HashSet<u32>) -> Vec<u32> {
    let mut new_pids: Vec<_> = current_pids.difference(known_pids).copied().collect();
    new_pids.sort_unstable();
    new_pids
}

pub fn get_current_pids() -> io::Result<HashSet<u32>> {
    let mut pids = HashSet::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
            pids.insert(pid);
        }
    }
    Ok(pids)
}

#[cfg(test)]
mod tests {
    use std::{
        process::{Child, Command, Stdio},
        thread,
        time::Duration,
    };

    use super::*;

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn newly_observed_pids_are_unique_and_sorted() {
        let known_pids = HashSet::from([2, 9]);
        let current_pids = HashSet::from([7, 9, 3, 2]);

        assert_eq!(newly_observed_pids(&known_pids, &current_pids), [3, 7]);
    }

    #[test]
    fn newly_started_process_is_emitted_once_with_the_proc_source() {
        let mut monitor = ProcessMonitor::new();
        let child = Command::new("tail")
            .args(["-f", "/dev/null"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("tail should be available on the Linux test runner");
        let child_pid = child.id();
        let _child_guard = ChildGuard(child);

        let event = (0..40)
            .find_map(|_| {
                let events = monitor
                    .check_new_processes()
                    .expect("reading /proc should succeed");
                let event = events.into_iter().find(|event| {
                    serde_json::from_str::<serde_json::Value>(event)
                        .is_ok_and(|value| value["process"]["pid"] == child_pid)
                });
                if event.is_none() {
                    thread::sleep(Duration::from_millis(25));
                }
                event
            })
            .expect("the new child should be observed within one second");

        let value: serde_json::Value = serde_json::from_str(&event).unwrap();
        assert_eq!(value["event_type"], "process_observed");
        assert_eq!(value["source"], "proc_fallback");

        let subsequent_events = monitor
            .check_new_processes()
            .expect("the subsequent /proc scan should succeed");
        assert!(!subsequent_events.iter().any(|event| {
            serde_json::from_str::<serde_json::Value>(event)
                .is_ok_and(|value| value["process"]["pid"] == child_pid)
        }));
    }
}

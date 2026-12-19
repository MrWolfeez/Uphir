use std::{
    io,
    sync::mpsc::{self, TryRecvError},
    time::{Duration, SystemTime},
};

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Gauge, List, ListItem, Paragraph},
    Frame, Terminal,
};
use serde_json::Value;

pub struct EDRDashboard {
    events: Vec<EDREvent>,
    stats: EDRStats,
    mode: String,
    warning: Option<String>,
}

#[derive(Clone)]
pub struct EDREvent {
    pub timestamp: String,
    pub event_type: String,
    pub source: String,
    pub pid: u32,
    pub command: String,
    pub uid: Option<u32>,
    pub args: Vec<String>,
}

pub struct EDRStats {
    pub total_events: u64,
    pub ebpf_events: u64,
    pub proc_events: u64,
    pub events_per_sec: f64,
    pub last_update: SystemTime,
    pub start_time: SystemTime,
}

impl Default for EDRStats {
    fn default() -> Self {
        let now = SystemTime::now();
        Self {
            total_events: 0,
            ebpf_events: 0,
            proc_events: 0,
            events_per_sec: 0.0,
            last_update: now,
            start_time: now,
        }
    }
}

impl EDRDashboard {
    pub fn new(mode: impl Into<String>, warning: Option<String>) -> Self {
        Self {
            events: Vec::new(),
            stats: EDRStats::default(),
            mode: mode.into(),
            warning,
        }
    }

    pub fn run(
        &mut self,
        event_receiver: mpsc::Receiver<String>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Setup terminal
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;

        let mut last_stats_update = SystemTime::now();

        // Main loop
        loop {
            // Process incoming events
            if self.process_pending_events(&event_receiver) {
                break;
            }

            // Update stats every second
            if last_stats_update
                .elapsed()
                .unwrap_or(Duration::from_secs(0))
                .as_secs()
                >= 1
            {
                self.update_stats();
                last_stats_update = SystemTime::now();
            }

            // Render UI
            terminal.draw(|f| self.render_ui(f))?;

            // Handle input
            if event::poll(Duration::from_millis(100))? {
                if let Event::Key(key) = event::read()? {
                    if key.kind == KeyEventKind::Press {
                        match key.code {
                            KeyCode::Char('q') => break,
                            KeyCode::Char('c') => self.events.clear(),
                            KeyCode::Char('r') => self.reset_stats(),
                            KeyCode::Char('h') => {} // Help - à implémenter
                            _ => {}
                        }
                    }
                }
            }
        }

        // Cleanup
        disable_raw_mode()?;
        execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
        terminal.show_cursor()?;

        Ok(())
    }

    fn render_ui(&self, frame: &mut Frame) {
        let header_height = if self.warning.is_some() { 4 } else { 3 };
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(header_height), // Header
                Constraint::Length(6),             // Stats
                Constraint::Min(0),                // Events
                Constraint::Length(3),             // Footer
            ])
            .split(frame.area());

        // Header
        let uptime = self
            .stats
            .start_time
            .elapsed()
            .unwrap_or(Duration::from_secs(0))
            .as_secs();
        let mut header_text = format!(
            "🛡️  EDR Probe - Mode: {} | Events: {} | Rate: {:.1}/s | Uptime: {}s",
            self.mode, self.stats.total_events, self.stats.events_per_sec, uptime
        );
        if let Some(warning) = &self.warning {
            header_text.push('\n');
            header_text.push_str(warning);
        }
        let header_color = if self.warning.is_some() {
            Color::Yellow
        } else {
            Color::Green
        };
        let header = Paragraph::new(header_text)
            .style(
                Style::default()
                    .fg(header_color)
                    .add_modifier(Modifier::BOLD),
            )
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("EDR Dashboard"),
            );
        frame.render_widget(header, chunks[0]);

        // Stats panel
        self.render_stats_panel(frame, chunks[1]);

        // Events list
        self.render_events_panel(frame, chunks[2]);

        // Footer
        let footer =
            Paragraph::new("⚡ eBPF Real-time | 'q' quit | 'c' clear | 'r' reset | 'h' help")
                .style(Style::default().fg(Color::Gray))
                .block(Block::default().borders(Borders::ALL));
        frame.render_widget(footer, chunks[3]);
    }

    fn render_stats_panel(&self, frame: &mut Frame, area: Rect) {
        let stats_chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(40),
                Constraint::Percentage(30),
                Constraint::Percentage(30),
            ])
            .split(area);

        // Left stats - Counters
        let left_stats = [
            format!("📊 Total Events: {}", self.stats.total_events),
            format!("🚀 eBPF Events: {}", self.stats.ebpf_events),
            format!("📁 /proc Events: {}", self.stats.proc_events),
            format!("⚡ Events/sec: {:.1}", self.stats.events_per_sec),
        ];

        let left_widget = Paragraph::new(left_stats.join("\n"))
            .block(Block::default().borders(Borders::ALL).title("Statistics"))
            .style(Style::default().fg(Color::Cyan));
        frame.render_widget(left_widget, stats_chunks[0]);

        // Middle - eBPF Ratio Gauge
        let ebpf_ratio = if self.stats.total_events > 0 {
            (self.stats.ebpf_events as f64 / self.stats.total_events as f64) * 100.0
        } else {
            0.0
        };

        let gauge = Gauge::default()
            .block(Block::default().borders(Borders::ALL).title("eBPF Ratio"))
            .gauge_style(Style::default().fg(Color::Green))
            .ratio(ebpf_ratio / 100.0)
            .label(format!("{:.1}%", ebpf_ratio));
        frame.render_widget(gauge, stats_chunks[1]);

        // Right - Process Summary
        let unique_pids = self
            .events
            .iter()
            .map(|e| e.pid)
            .collect::<std::collections::HashSet<_>>()
            .len();

        let unique_commands = self
            .events
            .iter()
            .map(|e| &e.command)
            .collect::<std::collections::HashSet<_>>()
            .len();

        let process_stats = [
            format!("🔢 Unique PIDs: {}", unique_pids),
            format!("📋 Commands: {}", unique_commands),
            format!(
                "🎯 Last PID: {}",
                self.events
                    .last()
                    .map(|e| e.pid.to_string())
                    .unwrap_or("None".to_string())
            ),
        ];

        let process_widget = Paragraph::new(process_stats.join("\n"))
            .block(Block::default().borders(Borders::ALL).title("Process Info"))
            .style(Style::default().fg(Color::Yellow));
        frame.render_widget(process_widget, stats_chunks[2]);
    }

    fn render_events_panel(&self, frame: &mut Frame, area: Rect) {
        let events: Vec<ListItem> = self
            .events
            .iter()
            .rev()
            .take(50) // Derniers 50 events
            .map(|event| {
                let source_icon = match event.source.as_str() {
                    "ebpf_kernel" => "🚀",
                    "proc_fallback" => "📁",
                    _ => "❓",
                };

                let args_preview = if event.args.is_empty() {
                    "".to_string()
                } else {
                    format!(" [{}]", event.args.join(" "))
                };
                let uid = event
                    .uid
                    .map(|uid| uid.to_string())
                    .unwrap_or_else(|| "?".to_string());

                ListItem::new(format!(
                    "{} [{}] PID:{:>6} UID:{:>5} {:>12} → {}{}",
                    source_icon,
                    event.timestamp,
                    event.pid,
                    uid,
                    event.command,
                    event.event_type,
                    args_preview
                ))
                .style(match event.source.as_str() {
                    "ebpf_kernel" => Style::default().fg(Color::Green),
                    "proc_fallback" => Style::default().fg(Color::Yellow),
                    _ => Style::default().fg(Color::White),
                })
            })
            .collect();

        let events_list = List::new(events)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Recent Events"),
            )
            .highlight_style(
                Style::default()
                    .bg(Color::Blue)
                    .add_modifier(Modifier::BOLD),
            );
        frame.render_widget(events_list, area);
    }

    fn parse_json_event(&self, json_str: &str) -> Result<EDREvent, Box<dyn std::error::Error>> {
        let json: Value = serde_json::from_str(json_str)?;

        // Extraction des arguments s'ils existent
        let mut args = Vec::new();
        if let Some(process) = json.get("process") {
            if let Some(args_array) = process.get("args") {
                if let Some(args_arr) = args_array.as_array() {
                    for arg in args_arr {
                        if let Some(arg_str) = arg.as_str() {
                            args.push(arg_str.to_string());
                        }
                    }
                }
            }
        }

        Ok(EDREvent {
            timestamp: json["timestamp"].as_str().unwrap_or("").to_string(),
            event_type: json["event_type"].as_str().unwrap_or("unknown").to_string(),
            source: json["source"].as_str().unwrap_or("unknown").to_string(),
            pid: json["process"]["pid"].as_u64().unwrap_or(0) as u32,
            command: json["process"]["command"]
                .as_str()
                .unwrap_or("")
                .to_string(),
            uid: json["process"]["uid"].as_u64().map(|u| u as u32),
            args,
        })
    }

    /// Drain pending messages. Return true when the producer has disconnected.
    fn process_pending_events(&mut self, event_receiver: &mpsc::Receiver<String>) -> bool {
        loop {
            match event_receiver.try_recv() {
                Ok(json_event) => match self.parse_json_event(&json_event) {
                    Ok(event) => self.add_event(event),
                    Err(error) => {
                        eprintln!("⚠️ Événement JSON du dashboard ignoré : {error}");
                    }
                },
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Disconnected) => return true,
            }
        }
    }

    fn add_event(&mut self, event: EDREvent) {
        // Update stats
        self.stats.total_events += 1;
        match event.source.as_str() {
            "ebpf_kernel" => self.stats.ebpf_events += 1,
            "proc_fallback" => self.stats.proc_events += 1,
            _ => {}
        }

        // Update mode detection
        if self.stats.ebpf_events > 0 {
            self.mode = "eBPF Active".to_string();
        } else if self.stats.proc_events > 0 {
            self.mode = "/proc Fallback".to_string();
        }

        self.events.push(event);

        // Keep only last 1000 events
        if self.events.len() > 1000 {
            self.events.remove(0);
        }
    }

    fn update_stats(&mut self) {
        self.update_stats_at(SystemTime::now());
    }

    fn update_stats_at(&mut self, now: SystemTime) {
        if let Ok(duration) = now.duration_since(self.stats.last_update) {
            let seconds = duration.as_secs_f64();
            if seconds > 0.0 {
                // Calculate events per second over a sliding window
                let recent_window = 10; // 10 seconds
                let recent_events = self
                    .events
                    .iter()
                    .filter(|_| true) // Could filter by timestamp if needed
                    .count();
                self.stats.events_per_sec =
                    recent_events as f64 / seconds.min(recent_window as f64);
            }
        }
        self.stats.last_update = now;
    }

    fn reset_stats(&mut self) {
        self.stats = EDRStats::default();
        self.events.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drains_events_from_channel_and_updates_source_statistics() {
        let mut dashboard = EDRDashboard::new("auto", None);
        let (sender, receiver) = mpsc::channel();

        sender
            .send(
                r#"{"timestamp":"2026-12-10T12:00:00Z","event_type":"execve","source":"ebpf_kernel","process":{"pid":42,"uid":1000,"command":"sh","args":["-c","echo hello"]}}"#.to_string(),
            )
            .unwrap();
        sender.send("not valid JSON".to_string()).unwrap();
        sender
            .send(
                r#"{"timestamp":"2026-12-10T12:00:01Z","event_type":"process_observed","source":"proc_fallback","process":{"pid":43,"command":"echo","args":["hello"]}}"#.to_string(),
            )
            .unwrap();

        assert!(!dashboard.process_pending_events(&receiver));

        assert_eq!(dashboard.stats.total_events, 2);
        assert_eq!(dashboard.stats.ebpf_events, 1);
        assert_eq!(dashboard.stats.proc_events, 1);
        assert_eq!(dashboard.mode, "eBPF Active");
        assert_eq!(dashboard.events[0].pid, 42);
        assert_eq!(dashboard.events[0].uid, Some(1000));
        assert_eq!(dashboard.events[0].args, ["-c", "echo hello"]);
        assert_eq!(dashboard.events[1].pid, 43);
        assert_eq!(dashboard.events[1].uid, None);
        assert_eq!(dashboard.events[1].args, ["hello"]);

        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        dashboard.stats.last_update = start;
        dashboard.update_stats_at(start + Duration::from_secs(2));
        assert_eq!(dashboard.stats.events_per_sec, 1.0);
    }

    #[test]
    fn disconnected_event_channel_ends_dashboard_loop() {
        let (sender, receiver) = mpsc::channel();
        drop(sender);

        let mut dashboard = EDRDashboard::new("auto", None);

        assert!(dashboard.process_pending_events(&receiver));
    }

    #[test]
    fn proc_only_events_select_fallback_mode_and_stats_reset_clears_state() {
        let mut dashboard = EDRDashboard::new("auto", None);
        let event = dashboard
            .parse_json_event(
                r#"{"timestamp":"2026-12-10T12:00:00Z","event_type":"execve","source":"proc_fallback","process":{"pid":7,"command":"echo","args":[]}}"#,
            )
            .unwrap();

        dashboard.add_event(event);

        assert_eq!(dashboard.mode, "/proc Fallback");
        assert_eq!(dashboard.stats.total_events, 1);
        assert_eq!(dashboard.stats.proc_events, 1);

        dashboard.reset_stats();

        assert!(dashboard.events.is_empty());
        assert_eq!(dashboard.stats.total_events, 0);
        assert_eq!(dashboard.stats.ebpf_events, 0);
        assert_eq!(dashboard.stats.proc_events, 0);
        assert_eq!(dashboard.stats.events_per_sec, 0.0);
    }
}

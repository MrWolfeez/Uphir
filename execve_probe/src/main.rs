use std::{process::ExitCode, sync::mpsc, thread, time::Duration};

use anyhow::{anyhow, Result};
use clap::Parser;
use shared::{
    parse_execve_event, ParsedExecveEvent, EXECVE_FLAG_ARGS_TRUNCATED,
    EXECVE_FLAG_FILENAME_TRUNCATED, EXECVE_FLAG_READ_ERROR,
};
use tokio::signal;

mod backend;
mod dashboard;
mod events;
mod process;
mod utils;

use backend::{decide, init_ebpf, Backend, EbpfRuntime, FatalError, InitAttempt, InitError, Mode};
use dashboard::EDRDashboard;
use process::monitor::ProcessMonitor;

const EXIT_SUCCESS: u8 = 0;
const EXIT_RUNTIME_ERROR: u8 = 1;
const EXIT_CLI_ERROR: u8 = 2;

#[derive(Debug, Parser)]
#[command(
    name = "execve_probe",
    version,
    about = "Surveille les exécutions Linux avec eBPF et un fallback /proc"
)]
struct Cli {
    /// Affiche le dashboard TUI.
    #[arg(long)]
    dashboard: bool,

    /// Sélectionne automatiquement le backend ou impose eBPF ou /proc.
    #[arg(long, value_enum, default_value_t = Mode::Auto)]
    mode: Mode,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let exit_code = if error.use_stderr() {
                EXIT_CLI_ERROR
            } else {
                EXIT_SUCCESS
            };
            if let Err(print_error) = error.print() {
                eprintln!("Impossible d'afficher l'aide CLI : {print_error}");
            }
            return ExitCode::from(exit_code);
        }
    };

    match run(cli).await {
        Ok(()) => ExitCode::from(EXIT_SUCCESS),
        Err(error) => {
            eprintln!("❌ {error:#}");
            ExitCode::from(EXIT_RUNTIME_ERROR)
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    if cli.dashboard {
        eprintln!(
            "🎯 EDR Probe v{} - Mode Dashboard TUI",
            env!("CARGO_PKG_VERSION")
        );
    } else {
        eprintln!(
            "🎯 EDR Probe v{} - Mode Hybride Intelligent",
            env!("CARGO_PKG_VERSION")
        );
        eprintln!("💡 Utilisez --dashboard pour l'interface TUI");
    }
    eprintln!("🔧 Mode demandé : {}", cli.mode);

    let backend = initialize_backend(cli.mode).map_err(anyhow::Error::new)?;

    if cli.dashboard {
        run_dashboard_mode(backend).await
    } else {
        match backend {
            Backend::Ebpf(runtime) => run_ebpf_mode(runtime, OutputTarget::Stdout).await,
            Backend::ProcFs { .. } => {
                eprintln!("📊 Mode /proc activé - Arguments complets !");
                run_proc_mode().await
            }
        }
    }
}

fn initialize_backend(mode: Mode) -> std::result::Result<Backend<EbpfRuntime>, FatalError> {
    let attempt = match mode {
        Mode::ProcFs => InitAttempt::Skipped,
        Mode::Auto | Mode::Ebpf => {
            eprintln!("📡 Initialisation complète du backend eBPF...");
            match init_ebpf() {
                Ok(runtime) => InitAttempt::Ready(runtime),
                Err(error) => InitAttempt::Failed(error),
            }
        }
    };

    match decide(mode, attempt) {
        Ok(Backend::Ebpf(runtime)) => {
            eprintln!(
                "✅ Backend eBPF opérationnel : sys_enter_execve, sys_exit_execve et EVENTS prêts"
            );
            Ok(Backend::Ebpf(runtime))
        }
        Ok(Backend::ProcFs {
            fallback_reason: Some(error),
        }) => {
            eprintln!("⚠️  Initialisation eBPF impossible : {}", error.detailed());
            print_privilege_hint(&error);
            eprintln!("📁 Fallback automatique vers /proc");
            Ok(Backend::ProcFs {
                fallback_reason: Some(error),
            })
        }
        Ok(Backend::ProcFs {
            fallback_reason: None,
        }) => {
            eprintln!("📁 Backend /proc demandé explicitement ; eBPF non tenté");
            Ok(Backend::ProcFs {
                fallback_reason: None,
            })
        }
        Err(error) => {
            if let Some(init_error) = error.init_error() {
                print_privilege_hint(init_error);
            }
            Err(error)
        }
    }
}

fn print_privilege_hint(error: &InitError) {
    if error.category() == backend::InitErrorCategory::Environment
        && unsafe { libc::geteuid() } != 0
    {
        eprintln!(
            "ℹ️  UID effectif non-root ; vérifiez root ou les capabilities BPF/PERFMON requises"
        );
    }
}

/// Dashboard TUI using the already selected backend.
async fn run_dashboard_mode(backend: Backend<EbpfRuntime>) -> Result<()> {
    let (mode_label, warning) = match &backend {
        Backend::Ebpf(_) => ("eBPF Active", None),
        Backend::ProcFs { fallback_reason } => {
            let cause = fallback_reason
                .as_ref()
                .map(|error| format!(" Cause : {}.", error.stage()))
                .unwrap_or_default();
            (
                "/proc Fallback",
                Some(format!(
                    "⚠ Backend /proc actif.{cause} Les événements reflètent les nouveaux processus vus par polling."
                )),
            )
        }
    };

    let (tx, rx) = mpsc::channel();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let producer_handle = tokio::spawn(async move {
        let producer = async move {
            match backend {
                Backend::Ebpf(runtime) => run_ebpf_mode(runtime, OutputTarget::Dashboard(tx)).await,
                Backend::ProcFs { .. } => run_proc_mode_with_channel(tx).await,
            }
        };

        if let Err(error) = stop_on_dashboard_close(producer, shutdown_rx).await {
            eprintln!("❌ Erreur du collecteur : {error:#}");
        }
    });

    let dashboard_handle = thread::spawn(move || {
        let mut dashboard = EDRDashboard::new(mode_label, warning);
        if let Err(error) = dashboard.run(rx) {
            eprintln!("❌ Erreur Dashboard : {error}");
        }
        let _ = shutdown_tx.send(());
    });

    let dashboard_result = dashboard_handle.join();
    producer_handle
        .await
        .map_err(|_| anyhow!("le thread du collecteur a paniqué"))?;
    dashboard_result.map_err(|_| anyhow!("le thread du dashboard a paniqué"))?;

    Ok(())
}

/// `/proc` collector for the terminal output.
async fn run_proc_mode() -> Result<()> {
    eprintln!("📁 Monitoring /proc avec arguments complets...");
    eprintln!("⏱️  Polling: 500ms | Format: JSON avec args");
    eprintln!("⏹️  Ctrl-C pour arrêter");

    let mut monitor = ProcessMonitor::new();

    loop {
        tokio::select! {
            _ = signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_millis(500)) => {
                match monitor.check_new_processes() {
                    Ok(events) => {
                        for event in events {
                            println!("{event}");
                        }
                    }
                    Err(error) => eprintln!("⚠️ Lecture de /proc impossible : {error}; nouvelle tentative au prochain cycle"),
                }
            }
        }
    }

    monitor.print_final_stats();
    eprintln!("🎉 Session terminée - Mode hybride opérationnel !");

    Ok(())
}

/// Poll `/proc` and send normalized process events to the dashboard.
async fn run_proc_mode_with_channel(tx: mpsc::Sender<String>) -> Result<()> {
    eprintln!("📁 Monitoring /proc pour le dashboard...");
    eprintln!("⏱️  Polling /proc toutes les 500 ms ; les timestamps sont approximatifs");

    let mut monitor = ProcessMonitor::new();
    let mut interval = tokio::time::interval(Duration::from_millis(500));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = signal::ctrl_c() => break,
            _ = interval.tick() => {
                match monitor.check_new_processes() {
                    Ok(events) => {
                        if !send_proc_events(&tx, events) {
                            eprintln!("ℹ️  Dashboard fermé ; arrêt du collecteur /proc");
                            break;
                        }
                    }
                    Err(error) => eprintln!("⚠️ Lecture de /proc impossible : {error}; le dashboard continue et une nouvelle tentative sera faite"),
                }
            }
        }
    }

    Ok(())
}

fn send_proc_events(sender: &mpsc::Sender<String>, events: Vec<String>) -> bool {
    for event in events {
        if sender.send(event).is_err() {
            return false;
        }
    }
    true
}

async fn stop_on_dashboard_close<F>(
    producer: F,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    tokio::select! {
        result = producer => result,
        _ = shutdown => {
            eprintln!("ℹ️  Dashboard fermé ; arrêt du collecteur");
            Ok(())
        }
    }
}

enum OutputTarget {
    Stdout,
    Dashboard(mpsc::Sender<String>),
}

impl OutputTarget {
    fn emit(&self, json: String) -> bool {
        match self {
            Self::Stdout => {
                println!("{json}");
                true
            }
            Self::Dashboard(tx) => tx.send(json).is_ok(),
        }
    }
}

/// Consume an initialized eBPF runtime for stdout or the dashboard channel.
async fn run_ebpf_mode(mut runtime: EbpfRuntime, output: OutputTarget) -> Result<()> {
    eprintln!("📊 Écoute ExecveEvent ABI v2 temps réel...");
    eprintln!("⏹️  Ctrl-C pour arrêter");

    let start_time = std::time::Instant::now();
    let mut event_count = 0u64;

    'monitoring: loop {
        tokio::select! {
            _ = signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                while let Some(item) = runtime.events.next() {
                    match parse_execve_event(&item) {
                        Ok(event) => {
                            if !output.emit(format_execve_event_as_json(&event)) {
                                eprintln!("ℹ️  Consommateur fermé ; arrêt du collecteur eBPF");
                                break 'monitoring;
                            }
                            event_count += 1;
                        }
                        Err(error) => {
                            eprintln!("⚠️  Événement RingBuf rejeté : {error}");
                        }
                    }
                }
            }
        }
    }

    eprintln!("🎉 Mode eBPF terminé - {event_count} événements capturés en temps réel !");
    eprintln!("⏱️  Uptime: {:.1}s", start_time.elapsed().as_secs_f64());
    Ok(())
}

/*
 * JSON event formatting stays shared by stdout and dashboard output below.
 */
/// Format an ExecveEvent as normalized JSON for stdout or the dashboard.
fn format_execve_event_as_json(event: &ParsedExecveEvent) -> String {
    let timestamp_str = jiff::Timestamp::now().to_string();

    let (timestamp_ns, process, capture) = match event {
        ParsedExecveEvent::V1(event) => {
            let comm = nul_terminated_string(&event.comm);
            let process = serde_json::json!({
                "pid": event.pid,
                "ppid": null,
                "user": null,
                "uid": event.uid,
                "command": comm.clone(),
                "comm_before_exec": comm,
                "executable": "unknown",
                "full_command": comm,
                "args": [],
                "args_truncated": false,
                "filename_truncated": false,
                "capture_error": false,
                "exec_succeeded": null,
                "syscall_result": null,
                "errno": null
            });
            (event.timestamp_ns, process, serde_json::json!({}))
        }
        ParsedExecveEvent::V2(event) => {
            let comm = nul_terminated_string(&event.comm);
            let mut executable = String::from_utf8_lossy(event.filename_bytes()).into_owned();
            if executable.is_empty() {
                executable = "unknown".to_string();
            }

            let argv: Vec<String> = (0..usize::from(event.args_count))
                .filter_map(|index| event.argument_bytes(index))
                .map(|argument| String::from_utf8_lossy(argument).into_owned())
                .collect();
            let command_source = if executable == "unknown" {
                argv.first().unwrap_or(&comm)
            } else {
                &executable
            };
            let command = command_source
                .rsplit('/')
                .find(|part| !part.is_empty())
                .unwrap_or(&comm)
                .to_string();
            let full_command = if argv.is_empty() {
                executable.clone()
            } else {
                argv.join(" ")
            };
            let args = if argv.len() > 1 {
                argv[1..].to_vec()
            } else {
                Vec::new()
            };
            let errno = if event.syscall_ret < 0 {
                event.syscall_ret.checked_neg()
            } else {
                None
            };
            let args_truncated = event.flags & EXECVE_FLAG_ARGS_TRUNCATED != 0;
            let filename_truncated = event.flags & EXECVE_FLAG_FILENAME_TRUNCATED != 0;
            let capture_error = event.flags & EXECVE_FLAG_READ_ERROR != 0;

            let process = serde_json::json!({
                "pid": event.pid,
                "ppid": null,
                "user": null,
                "uid": event.uid,
                "command": command,
                "comm_before_exec": comm,
                "executable": executable,
                "full_command": full_command,
                "args": args,
                "args_truncated": args_truncated,
                "filename_truncated": filename_truncated,
                "capture_error": capture_error,
                "exec_succeeded": event.syscall_ret == 0,
                "syscall_result": event.syscall_ret,
                "errno": errno
            });
            let capture = serde_json::json!({
                "captured_args_count": event.args_count,
                "captured_args_bytes": event.args_total_len,
                "capture_flags": event.flags
            });
            (event.timestamp_ns, process, capture)
        }
    };

    let json_event = serde_json::json!({
        "timestamp": timestamp_str,
        "timestamp_ns": timestamp_ns,
        "event_type": "execve",
        "category": "EBPF_REALTIME",
        "source": "ebpf_kernel",
        "process": process,
        "metadata": {
            "emoji": "⚡",
            "description": "Real-time eBPF kernel event",
            "risk_level": 30,
            "tags": ["ebpf", "kernel", "realtime"],
            "event_abi_version": event.abi_version(),
            "event_size_bytes": event.event_size(),
            "capture": capture
        }
    });

    serde_json::to_string(&json_event).unwrap_or_else(|_| "{}".to_string())
}

fn nul_terminated_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use shared::{ExecveEvent, EXECVE_FLAG_ARGS_TRUNCATED};

    use super::*;

    #[test]
    fn proc_events_are_delivered_and_a_closed_dashboard_rejects_the_producer() {
        let (sender, receiver) = mpsc::channel();
        let event = r#"{"event_type":"process_observed","source":"proc_fallback"}"#.to_string();

        assert!(send_proc_events(&sender, vec![event.clone()]));
        assert_eq!(receiver.recv().unwrap(), event);

        drop(receiver);
        assert!(!send_proc_events(&sender, vec!["next event".to_string()]));
    }

    #[tokio::test]
    async fn dashboard_close_cancels_the_producer_future() {
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let producer = async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(())
        };
        let task = tokio::spawn(stop_on_dashboard_close(producer, shutdown_rx));

        shutdown_tx.send(()).unwrap();

        tokio::time::timeout(Duration::from_millis(100), task)
            .await
            .expect("producer should stop immediately")
            .unwrap()
            .unwrap();
    }

    #[test]
    fn cli_defaults_to_auto_without_dashboard() {
        let cli = Cli::try_parse_from(["execve_probe"]).expect("default CLI should parse");

        assert_eq!(cli.mode, Mode::Auto);
        assert!(!cli.dashboard);
    }

    #[test]
    fn cli_accepts_each_explicit_mode_and_dashboard_in_any_order() {
        for (value, expected) in [
            ("auto", Mode::Auto),
            ("ebpf", Mode::Ebpf),
            ("proc", Mode::ProcFs),
            ("proc-fs", Mode::ProcFs),
        ] {
            let cli = Cli::try_parse_from(["execve_probe", "--dashboard", "--mode", value])
                .expect("explicit mode should parse");
            assert_eq!(cli.mode, expected);
            assert!(cli.dashboard);
        }

        let cli = Cli::try_parse_from(["execve_probe", "--mode", "proc", "--dashboard"])
            .expect("option order should not matter");
        assert_eq!(cli.mode, Mode::ProcFs);
        assert!(cli.dashboard);
    }

    #[test]
    fn invalid_cli_value_uses_the_documented_exit_code() {
        let error = Cli::try_parse_from(["execve_probe", "--mode", "invalid"])
            .expect_err("invalid mode must be rejected");

        assert_eq!(error.exit_code(), i32::from(EXIT_CLI_ERROR));
    }

    fn captured_event(syscall_ret: i64) -> ParsedExecveEvent {
        let mut event = ExecveEvent::new(42, 1234, 1000, *b"fish\0\0\0\0\0\0\0\0\0\0\0\0");
        event.syscall_ret = syscall_ret;
        event.filename[..12].copy_from_slice(b"/usr/bin/git");
        event.filename_len = 12;

        for (index, argument) in [b"git".as_slice(), b"status".as_slice()]
            .into_iter()
            .enumerate()
        {
            event.arguments[index][..argument.len()].copy_from_slice(argument);
            event.argument_lengths[index] = argument.len() as u8;
            event.args_total_len += argument.len() as u16;
            event.args_count += 1;
        }
        ParsedExecveEvent::V2(event)
    }

    #[test]
    fn formats_captured_filename_arguments_and_result() {
        let json: serde_json::Value =
            serde_json::from_str(&format_execve_event_as_json(&captured_event(0))).unwrap();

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
                json["process"].get(field).is_some(),
                "missing process field {field}"
            );
        }
        assert_eq!(json["process"]["command"], "git");
        assert_eq!(json["process"]["executable"], "/usr/bin/git");
        assert_eq!(json["process"]["full_command"], "git status");
        assert_eq!(json["process"]["args"], serde_json::json!(["status"]));
        assert_eq!(json["process"]["comm_before_exec"], "fish");
        assert_eq!(json["process"]["exec_succeeded"], true);
        assert_eq!(json["process"]["syscall_result"], 0);
        assert_eq!(json["metadata"]["event_abi_version"], 2);
        assert_eq!(json["metadata"]["event_size_bytes"], 1864);
    }

    #[test]
    fn formats_failure_errno_and_truncation() {
        let mut event = match captured_event(-2) {
            ParsedExecveEvent::V2(event) => event,
            ParsedExecveEvent::V1(_) => unreachable!(),
        };
        event.flags |= EXECVE_FLAG_ARGS_TRUNCATED;
        let json: serde_json::Value =
            serde_json::from_str(&format_execve_event_as_json(&ParsedExecveEvent::V2(event)))
                .unwrap();

        assert_eq!(json["process"]["exec_succeeded"], false);
        assert_eq!(json["process"]["syscall_result"], -2);
        assert_eq!(json["process"]["errno"], 2);
        assert_eq!(json["process"]["args_truncated"], true);
    }
}

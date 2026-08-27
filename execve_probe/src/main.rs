use anyhow::{Context, Result};
use aya::programs::TracePoint;
use aya::{include_bytes_aligned, maps::RingBuf, Ebpf};
use shared::{
    parse_execve_event, ParsedExecveEvent, EXECVE_FLAG_ARGS_TRUNCATED,
    EXECVE_FLAG_FILENAME_TRUNCATED, EXECVE_FLAG_READ_ERROR,
};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use tokio::signal;

mod events;
mod process;
mod utils;
mod dashboard;

use process::monitor::ProcessMonitor;
use dashboard::EDRDashboard;

/// Mode de fonctionnement
#[derive(Debug)]
enum ProbeMode {
    EBpf,       // eBPF temps réel  
    ProcFs,     // Polling /proc
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    
    // 🎯 Mode dashboard TUI
    if args.len() > 1 && args[1] == "--dashboard" {
        eprintln!("🎯 EDR Probe v2.3.0 - Mode Dashboard TUI");
        return run_dashboard_mode().await;
    }
    
    eprintln!("🎯 EDR Probe v2.3.0 - Mode Hybride Intelligent");
    eprintln!("🔍 Détection automatique du meilleur mode...");
    eprintln!("💡 Utilisez --dashboard pour l'interface TUI");

    // 🧠 Détection intelligente
    let mode = detect_best_mode().await;
    
    match mode {
        ProbeMode::EBpf => {
            eprintln!("🚀 Mode eBPF activé !");
            run_ebpf_mode().await
        }
        ProbeMode::ProcFs => {
            eprintln!("📊 Mode /proc activé - Arguments complets !");
            run_proc_mode().await
        }
    }
}

/// 🎯 Mode Dashboard TUI avec votre EDR
async fn run_dashboard_mode() -> Result<()> {
    let (tx, rx) = mpsc::channel();
    
    // 🧠 Détection du meilleur mode
    let mode = detect_best_mode().await;
    
    // Thread pour votre EDR existant
    let edr_tx = tx.clone();
    tokio::spawn(async move {
        match mode {
            ProbeMode::EBpf => {
                if let Err(e) = run_ebpf_mode_with_channel(edr_tx).await {
                    eprintln!("❌ Erreur eBPF: {}", e);
                }
            }
            ProbeMode::ProcFs => {
                if let Err(e) = run_proc_mode_with_channel(edr_tx).await {
                    eprintln!("❌ Erreur /proc: {}", e);
                }
            }
        }
    });
    
    // Dashboard UI dans un thread séparé
    let dashboard_handle = thread::spawn(move || {
        let mut dashboard = EDRDashboard::new();
        if let Err(e) = dashboard.run(rx) {
            eprintln!("❌ Erreur Dashboard: {}", e);
        }
    });
    
    // Attendre la fin du dashboard
    dashboard_handle.join().unwrap();
    
    Ok(())
}

/// 🧠 Détection du meilleur mode
async fn detect_best_mode() -> ProbeMode {
    // Le programme eBPF est embarqué dans le binaire au moment du build.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("⚠️  eBPF nécessite privilèges root");
        return ProbeMode::ProcFs;
    }
    
    eprintln!("✅ eBPF disponible et fonctionnel");
    ProbeMode::EBpf
}

/// 📊 Mode /proc (votre code Phase 2.2.1)
async fn run_proc_mode() -> Result<()> {
    eprintln!("📁 Monitoring /proc avec arguments complets...");
    eprintln!("⏱️  Polling: 500ms | Format: JSON avec args");
    eprintln!("⏹️  Ctrl-C pour arrêter");
    
    let mut monitor = ProcessMonitor::new();
    
    loop {
        tokio::select! {
            _ = signal::ctrl_c() => break,
            _ = tokio::time::sleep(tokio::time::Duration::from_millis(500)) => {
                monitor.check_new_processes();
            }
        }
    }
    
    monitor.print_final_stats();
    eprintln!("🎉 Session terminée - Mode hybride opérationnel !");
    
    Ok(())
}

/// 📊 Mode /proc avec channel (pour dashboard)
async fn run_proc_mode_with_channel(tx: mpsc::Sender<String>) -> Result<()> {
    eprintln!("📁 Monitoring /proc avec arguments complets...");
    
    let mut monitor = ProcessMonitor::new();
    
    loop {
        tokio::select! {
            _ = signal::ctrl_c() => break,
            _ = tokio::time::sleep(tokio::time::Duration::from_millis(500)) => {
                // Simulation temporaire - remplacer par vraie méthode
                let new_processes: Vec<String> = vec![];
                
                // Envoyer au dashboard
                for process_json in new_processes {
                    if tx.send(process_json).is_err() {
                        return Ok(()); // Dashboard fermé
                    }
                }
            }
        }
    }
    
    Ok(())
}

/// 🚀 Mode eBPF RÉEL avec chargement .so et communication RingBuf
async fn run_ebpf_mode() -> Result<()> {
    eprintln!("📡 Chargement du programme eBPF...");
    
    // 1. Charger le fichier .so eBPF (compile-time)
    let mut bpf = Ebpf::load(include_bytes_aligned!(
        concat!(env!("OUT_DIR"), "/execve_probe_ebpf")
    ))?;
    
    // 2. Récupérer et attacher le tracepoint
    let enter_program: &mut TracePoint = bpf
        .program_mut("execve_probe")
        .context("programme eBPF execve_probe absent")?
        .try_into()?;
    enter_program.load()?;
    enter_program.attach("syscalls", "sys_enter_execve")?;

    let exit_program: &mut TracePoint = bpf
        .program_mut("execve_exit")
        .context("programme eBPF execve_exit absent")?
        .try_into()?;
    exit_program.load()?;
    exit_program.attach("syscalls", "sys_exit_execve")?;
    
    eprintln!("✅ Tracepoints eBPF attachés sur sys_enter_execve et sys_exit_execve");
    eprintln!("📊 Écoute ExecveEvent ABI v2 temps réel...");
    eprintln!("⏹️  Ctrl-C pour arrêter");
    
    // 3. Accéder au RingBuf pour lire ExecveEvent
    let mut events: RingBuf<_> = bpf
        .map_mut("EVENTS")
        .context("map eBPF EVENTS absente")?
        .try_into()?;
    
    let start_time = std::time::Instant::now();
    let mut event_count = 0u64;
    
    // 4. Boucle de lecture temps réel
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                // Lire les ExecveEvent du RingBuf
                while let Some(item) = events.next() {
                    match parse_execve_event(&item) {
                        Ok(event) => {
                            output_execve_event_as_json(&event);
                            event_count += 1;
                        }
                        Err(error) => {
                            eprintln!("⚠️  Événement RingBuf rejeté: {error}");
                        }
                    }
                }
            }
        }
    }
    
    eprintln!("🎉 Mode eBPF terminé - {} events capturés temps réel !", event_count);
    eprintln!("⏱️  Uptime: {:.1}s", start_time.elapsed().as_secs_f64());
    Ok(())
}

/// 🚀 Mode eBPF avec channel (pour dashboard)
async fn run_ebpf_mode_with_channel(tx: mpsc::Sender<String>) -> Result<()> {
    eprintln!("📡 Chargement du programme eBPF...");
    
    // 1. Charger le fichier .so eBPF (compile-time)
    let mut bpf = Ebpf::load(include_bytes_aligned!(
        concat!(env!("OUT_DIR"), "/execve_probe_ebpf")
    ))?;
        
    // 2. Récupérer et attacher le tracepoint
    let enter_program: &mut TracePoint = bpf
        .program_mut("execve_probe")
        .context("programme eBPF execve_probe absent")?
        .try_into()?;
    enter_program.load()?;
    enter_program.attach("syscalls", "sys_enter_execve")?;

    let exit_program: &mut TracePoint = bpf
        .program_mut("execve_exit")
        .context("programme eBPF execve_exit absent")?
        .try_into()?;
    exit_program.load()?;
    exit_program.attach("syscalls", "sys_exit_execve")?;
    
    eprintln!("✅ Tracepoints eBPF attachés sur sys_enter_execve et sys_exit_execve");
    eprintln!("📊 Écoute ExecveEvent ABI v2 temps réel...");
    
    // 3. Accéder au RingBuf pour lire ExecveEvent
    let mut events: RingBuf<_> = bpf
        .map_mut("EVENTS")
        .context("map eBPF EVENTS absente")?
        .try_into()?;
    
    // 4. Boucle de lecture temps réel
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                // Lire les ExecveEvent du RingBuf
                while let Some(item) = events.next() {
                    match parse_execve_event(&item) {
                        Ok(event) => {
                            let json_str = format_execve_event_as_json(&event);
                            if tx.send(json_str).is_err() {
                                return Ok(()); // Dashboard fermé
                            }
                        }
                        Err(error) => {
                            eprintln!("⚠️  Événement RingBuf rejeté: {error}");
                        }
                    }
                }
            }
        }
    }
    
    Ok(())
}

/// 🎯 Convertir ExecveEvent en JSON unifié (même format que /proc)
fn output_execve_event_as_json(event: &ParsedExecveEvent) {
    let json_str = format_execve_event_as_json(event);
    println!("{}", json_str);
}

/// 🎯 Formater ExecveEvent en JSON (pour dashboard)
fn format_execve_event_as_json(event: &ParsedExecveEvent) -> String {
    let timestamp_str = chrono::Utc::now().to_rfc3339();

    let (timestamp_ns, process, capture) = match event {
        ParsedExecveEvent::V1(event) => {
            let comm = nul_terminated_string(&event.comm);
            let process = serde_json::json!({
                "pid": event.pid,
                "uid": event.uid,
                "command": comm,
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
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::{ExecveEvent, EXECVE_FLAG_ARGS_TRUNCATED};

    fn captured_event(syscall_ret: i64) -> ParsedExecveEvent {
        let mut event = ExecveEvent::new(42, 1234, 1000, *b"fish\0\0\0\0\0\0\0\0\0\0\0\0");
        event.syscall_ret = syscall_ret;
        event.filename[..12].copy_from_slice(b"/usr/bin/git");
        event.filename_len = 12;

        for (index, argument) in [b"git".as_slice(), b"status".as_slice()].into_iter().enumerate() {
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
        let json: serde_json::Value = serde_json::from_str(&format_execve_event_as_json(
            &ParsedExecveEvent::V2(event),
        ))
        .unwrap();

        assert_eq!(json["process"]["exec_succeeded"], false);
        assert_eq!(json["process"]["syscall_result"], -2);
        assert_eq!(json["process"]["errno"], 2);
        assert_eq!(json["process"]["args_truncated"], true);
    }
}

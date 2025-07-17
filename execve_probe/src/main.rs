use aya::{include_bytes_aligned, Ebpf, maps::RingBuf};
use aya::programs::TracePoint;
use std::time::Duration;
use anyhow::Result;
use tokio::signal;
use std::sync::mpsc;
use std::thread;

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
    // Test 1: Fichier eBPF existe ?
    let ebpf_path = "../target/bpfel-unknown-none/debug/deps/libexecve_probe_ebpf.so";
    if !std::path::Path::new(ebpf_path).exists() {
        eprintln!("⚠️  Fichier eBPF manquant: {}", ebpf_path);
        return ProbeMode::ProcFs;
    }
    
    // Test 2: Root ?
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
        "../../target/bpfel-unknown-none/debug/deps/libexecve_probe_ebpf.so"
    ))?;
    
    // 2. Récupérer et attacher le tracepoint
    let program: &mut TracePoint = bpf.program_mut("execve_probe").unwrap().try_into()?;
    program.load()?;
    program.attach("syscalls", "sys_enter_execve")?;
    
    eprintln!("✅ Tracepoint eBPF attaché sur sys_enter_execve");
    eprintln!("📊 Écoute SimpleEvent temps réel...");
    eprintln!("⏹️  Ctrl-C pour arrêter");
    
    // 3. Accéder au RingBuf pour lire SimpleEvent
    let mut events: RingBuf<_> = bpf.map_mut("EVENTS").unwrap().try_into()?;
    
    let start_time = std::time::Instant::now();
    let mut event_count = 0u64;
    
    // 4. Boucle de lecture temps réel
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                // Lire les SimpleEvent du RingBuf
                while let Some(item) = events.next() {
                    if let Ok(simple_event) = parse_simple_event(&item) {
                        // Convertir SimpleEvent → JSON (format unifié)
                        output_simple_event_as_json(&simple_event).await;
                        event_count += 1;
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
        "../../target/bpfel-unknown-none/debug/deps/libexecve_probe_ebpf.so"
    ))?;
        
    // 2. Récupérer et attacher le tracepoint
    let program: &mut TracePoint = bpf.program_mut("execve_probe").unwrap().try_into()?;
    program.load()?;
    program.attach("syscalls", "sys_enter_execve")?;
    
    eprintln!("✅ Tracepoint eBPF attaché sur sys_enter_execve");
    eprintln!("📊 Écoute SimpleEvent temps réel...");
    
    // 3. Accéder au RingBuf pour lire SimpleEvent
    let mut events: RingBuf<_> = bpf.map_mut("EVENTS").unwrap().try_into()?;
    
    // 4. Boucle de lecture temps réel
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(Duration::from_millis(10)) => {
                // Lire les SimpleEvent du RingBuf
                while let Some(item) = events.next() {
                    if let Ok(simple_event) = parse_simple_event(&item) {
                        // Convertir SimpleEvent → JSON et envoyer au dashboard
                        let json_str = format_simple_event_as_json(&simple_event).await;
                        if tx.send(json_str).is_err() {
                            return Ok(()); // Dashboard fermé
                        }
                    }
                }
            }
        }
    }
    
    Ok(())
}

/// 📊 Parser SimpleEvent depuis bytes RingBuf
fn parse_simple_event(data: &[u8]) -> Result<SimpleEvent> {
    if data.len() < std::mem::size_of::<SimpleEvent>() {
        return Err(anyhow::anyhow!("SimpleEvent trop court: {} bytes", data.len()));
    }
    
    // Conversion bytes → SimpleEvent
    let event = unsafe { 
        std::ptr::read(data.as_ptr() as *const SimpleEvent)
    };
    
    Ok(event)
}

/// 🎯 Convertir SimpleEvent en JSON unifié (même format que /proc)
async fn output_simple_event_as_json(event: &SimpleEvent) {
    let json_str = format_simple_event_as_json(event).await;
    println!("{}", json_str);
}

/// 🎯 Formater SimpleEvent en JSON (pour dashboard)
async fn format_simple_event_as_json(event: &SimpleEvent) -> String {
    let timestamp_str = chrono::Utc::now().to_rfc3339();
    
    // Extraire comm string (null-terminated)
    let comm_end = event.comm.iter().position(|&c| c == 0).unwrap_or(16);
    let comm_str = String::from_utf8_lossy(&event.comm[..comm_end]);
    
    let json_event = serde_json::json!({
        "timestamp": timestamp_str,
        "timestamp_ns": event.timestamp_ns,
        "event_type": "execve",
        "category": "EBPF_REALTIME",
        "source": "ebpf_kernel",
        "process": {
            "pid": event.pid,
            "uid": event.uid,
            "command": comm_str,
            "executable": "unknown",
            "full_command": comm_str,
            "args": [],
            "args_truncated": false
        },
        "metadata": {
            "emoji": "⚡",
            "description": "Real-time eBPF kernel event",
            "risk_level": 30,
            "tags": ["ebpf", "kernel", "realtime"]
        }
    });
    
    serde_json::to_string(&json_event).unwrap_or_else(|_| "{}".to_string())
}

// 📋 Structure SimpleEvent (identique au kernel)
#[repr(C)]
#[derive(Clone, Copy)]
struct SimpleEvent {
    timestamp_ns: u64,
    pid: u32,
    uid: u32,
    comm: [u8; 16],
}
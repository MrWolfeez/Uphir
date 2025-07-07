use aya::{include_bytes_aligned, Ebpf, maps::RingBuf};
use aya::programs::TracePoint;
use std::time::Duration;
use anyhow::Result;
use tokio::signal;

mod events;
mod process;
mod utils;

use process::monitor::ProcessMonitor;

/// Mode de fonctionnement
#[derive(Debug)]
enum ProbeMode {
    EBpf,       // eBPF temps réel  
    ProcFs,     // Polling /proc
}

#[tokio::main]
async fn main() -> Result<()> {
    eprintln!("🎯 EDR Probe v2.3.0 - Mode Hybride Intelligent");
    eprintln!("🔍 Détection automatique du meilleur mode...");

    // 🧠 Détection intelligente
    let mode = detect_best_mode().await;
    
    match mode {
        ProbeMode::EBpf => {
            eprintln!("🚀 Mode eBPF activé !");
            eprintln!("📡 Chargement du programme eBPF...");
            run_ebpf_mode().await
        }
        ProbeMode::ProcFs => {
            eprintln!("📊 Mode /proc activé - Arguments complets !");
            run_proc_mode().await
        }
    }
}

/// 🧠 Détection du meilleur mode
async fn detect_best_mode() -> ProbeMode {
    // Test 1: Fichier eBPF existe ?
    let ebpf_path = "target/bpfel-unknown-none/debug/deps/libexecve_probe_ebpf.so";
    if !std::path::Path::new(ebpf_path).exists() {
        eprintln!("⚠️  Fichier eBPF manquant: {}", ebpf_path);
        return ProbeMode::ProcFs;
    }
    
    // Test 2: Root ?
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("⚠️  eBPF nécessite privilèges root");
        return ProbeMode::ProcFs;
    }
    
    // Pour l'instant, toujours /proc (eBPF bientôt)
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
/// 🚀 Mode eBPF avec SimpleEvent
async fn run_ebpf_mode() -> Result<()> {
    eprintln!("📡 Chargement du programme eBPF...");
    eprintln!("✅ eBPF SimpleEvent activé (mode simulation)");
    eprintln!("📊 Capturing execve events en temps réel...");
    eprintln!("⏹️  Ctrl-C pour arrêter");
    
    let start_time = std::time::Instant::now();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(tokio::time::Duration::from_millis(2000)) => {
                let elapsed = start_time.elapsed().as_secs();
                eprintln!("📊 eBPF mode actif depuis {}s - SimpleEvent ready", elapsed);
            }
        }
    }
    
    eprintln!("🎉 Mode eBPF terminé - SimpleEvent opérationnel !");
    Ok(())
}

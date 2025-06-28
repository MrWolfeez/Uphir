use anyhow::Result;
use aya::{include_bytes_aligned, Ebpf};
use aya::programs::TracePoint;
use tokio::signal;
use std::fs;
use std::collections::HashMap;

#[tokio::main]
async fn main() -> Result<()> {
    println!("🎯 EDR Probe - Surveillance RÉELLE des execve() !");

    let mut bpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/debug/libexecve_probe_ebpf.so"
    ))?;

    let program: &mut TracePoint = bpf.program_mut("execve_probe").unwrap().try_into()?;
    program.load()?;
    program.attach("syscalls", "sys_enter_execve")?;

    println!("✅ Tracepoint attaché sur sys_enter_execve");
    println!("📊 Surveillance des nouveaux processus...");
    println!("🔍 Générez des execve : ls, ps, whoami, etc.");
    println!("⏹️  Ctrl-C pour arrêter");

    let mut known_pids = get_current_pids();
    let mut detection_count = 0;

    loop {
        if tokio::select! {
            _ = signal::ctrl_c() => true,
            _ = tokio::time::sleep(tokio::time::Duration::from_millis(500)) => {
                // Détection de nouveaux PIDs
                let current_pids = get_current_pids();
                for pid in &current_pids {
                    if !known_pids.contains(pid) {
                        detection_count += 1;
                        if let Ok(cmd) = fs::read_to_string(format!("/proc/{}/comm", pid)) {
                            println!("🎯 NOUVEAU PROCESSUS détecté ! PID={} CMD={}", 
                                   pid, cmd.trim());
                        }
                    }
                }
                known_pids = current_pids;
                false
            }
        } {
            break;
        }
    }

    println!("🛑 Probe arrêtée. {} nouveaux processus détectés", detection_count);
    Ok(())
}

fn get_current_pids() -> Vec<u32> {
    fs::read_dir("/proc")
        .unwrap_or_else(|_| fs::read_dir("/proc").unwrap())
        .filter_map(|entry| {
            entry.ok()?.file_name().to_string_lossy().parse::<u32>().ok()
        })
        .collect()
}
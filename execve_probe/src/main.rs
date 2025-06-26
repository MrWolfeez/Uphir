use anyhow::Result;
use aya::{include_bytes_aligned, Ebpf};
use aya::programs::KProbe;
use aya_log::EbpfLogger;
use log::info;
use tokio::signal;

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();

    // Charge le programme eBPF
    #[cfg(debug_assertions)]
    let mut bpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/debug/libexecve_probe_ebpf.so"
    ))?;
    
    #[cfg(not(debug_assertions))]
    let mut bpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/release/libexecve_probe_ebpf.so"
    ))?;

    // Initialise le logger
    if let Err(e) = EbpfLogger::init(&mut bpf) {
        eprintln!("Erreur d'initialisation du logger eBPF: {}", e);
    }

    // Attache la kprobe à sys_execve
    let program: &mut KProbe = bpf.program_mut("execve_probe").unwrap().try_into()?;
    program.load()?;
    program.attach("__x64_sys_execve", 0)?;

    info!("Kprobe attaché, attente de Ctrl-C…");

    signal::ctrl_c().await?;
    info!("Sortie.");

    Ok(())
}
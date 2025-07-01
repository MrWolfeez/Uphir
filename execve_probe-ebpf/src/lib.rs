// execve_probe-ebpf/src/lib.rs
// 🚀 Version adaptée utilisant shared::EdrEvent
#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{tracepoint, map},
    maps::RingBuf,
    programs::TracePointContext,
    helpers::{bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns},
};
use aya_log_ebpf::info;

// 🔗 Utiliser la structure partagée
use shared::{EdrEvent, EDR_FLAG_ARGS_TRUNCATED};

// 🔗 Map ringbuf pour communication kernel → userspace
#[map]
static mut EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 256, 0);

// 🎯 Tracepoint principal sur syscall execve
#[tracepoint]
pub fn execve_probe(ctx: TracePointContext) -> u32 {
    match try_execve_probe(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

// 🧠 Logique principale (séparée pour gestion d'erreurs)
fn try_execve_probe(ctx: TracePointContext) -> Result<u32, u32> {
    // 📊 Obtenir données du processus
    let pid_tgid = unsafe { bpf_get_current_pid_tgid() };
    let uid_gid = unsafe { bpf_get_current_uid_gid() };
    let timestamp = unsafe { bpf_ktime_get_ns() };
    
    let pid = (pid_tgid >> 32) as u32;
    let tgid = pid_tgid as u32;
    let uid = uid_gid as u32;
    let gid = (uid_gid >> 32) as u32;

    // 🎯 Créer événement EdrEvent partagé
    let mut event = EdrEvent::new();
    event.timestamp_ns = timestamp;
    event.pid = pid;
    event.tgid = tgid;
    event.uid = uid;
    event.gid = gid;
    event.ppid = 0; // TODO: Extraire PPID du contexte tracepoint
    
    // 📝 TODO: Extraire filename et arguments du TracePointContext
    // Complexe - nécessite lecture userspace pointers
    // Pour l'instant, on remplit comm avec bpf_get_current_comm
    if let Ok(comm) = aya_ebpf::helpers::bpf_get_current_comm() {
    let copy_len = core::cmp::min(comm.len(), 16);
    event.comm[..copy_len].copy_from_slice(&comm[..copy_len]);
    }
    
    // 📝 TODO Phase suivante: Extraire filename et args complets
    // let filename_ptr = ctx.arg::<*const u8>(0);
    // let args_ptr = ctx.arg::<*const *const u8>(1);
    
    // 🔍 Log pour debugging
    info!(&ctx, "📊 EXECVE: PID={}, TGID={}, UID={}", pid, tgid, uid);

    // 📤 Envoyer événement au userspace via ringbuf
    if let Some(mut entry) = unsafe { EVENTS.reserve::<EdrEvent>(0) } {
        entry.write(event);
        entry.submit(0);
        info!(&ctx, "✅ EdrEvent sent to userspace");
    } else {
        info!(&ctx, "❌ Failed to reserve ringbuf space");
    }

    Ok(0)
}

// 🚨 Handler de panic obligatoire pour eBPF
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}

// 📋 TODO pour extraction complète:
// 1. Lire filename depuis sys_enter_execve args
// 2. Parcourir argv[] array pour les arguments  
// 3. Copier dans event.filename et event.args_data
// 4. Gérer troncature si trop long
// 5. Optimiser pour performance kernel
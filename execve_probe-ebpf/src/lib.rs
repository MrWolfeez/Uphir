#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{tracepoint, map},
    maps::RingBuf,
    programs::TracePointContext,
    helpers::{bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns},
};
use aya_log_ebpf::info;

// 🔧 Structure simple pour eBPF (éviter stack overflow)
#[repr(C)]
#[derive(Clone, Copy)]
struct SimpleEvent {
    timestamp_ns: u64,
    pid: u32,
    uid: u32,
    comm: [u8; 16],
}

#[map]
static mut EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 256, 0);

#[tracepoint]
pub fn execve_probe(ctx: TracePointContext) -> u32 {
    match try_execve_probe(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_execve_probe(ctx: TracePointContext) -> Result<u32, u32> {
    let pid_tgid = unsafe { bpf_get_current_pid_tgid() };
    let uid_gid = unsafe { bpf_get_current_uid_gid() };
    let timestamp = unsafe { bpf_ktime_get_ns() };
    
    let pid = (pid_tgid >> 32) as u32;
    let uid = uid_gid as u32;

    // Event simple - pas de stack overflow
    // Dans execve_probe-ebpf/src/lib.rs - fonction try_execve_probe()
    let mut event = SimpleEvent {
        timestamp_ns: timestamp,
        pid,
        uid,
        comm: [0; 16],
    };

    // 🔧 Ajouter ça pour remplir le nom du processus :
    if let Ok(comm) = aya_ebpf::helpers::bpf_get_current_comm() {
        let copy_len = core::cmp::min(comm.len(), 16);
        event.comm[..copy_len].copy_from_slice(&comm[..copy_len]);
    }
        
    info!(&ctx, "📊 Simple EXECVE: PID={}, UID={}", pid, uid);

    // Envoyer au userspace
    if let Some(mut entry) = unsafe { EVENTS.reserve::<SimpleEvent>(0) } {
        entry.write(event);
        entry.submit(0);
        info!(&ctx, "✅ SimpleEvent sent");
    }

    Ok(0)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}

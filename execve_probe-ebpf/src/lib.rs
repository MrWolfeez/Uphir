#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
    },
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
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
static EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 256, 0);

#[tracepoint]
pub fn execve_probe(ctx: TracePointContext) -> u32 {
    match try_execve_probe(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_execve_probe(ctx: TracePointContext) -> Result<u32, u32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    let timestamp = unsafe { bpf_ktime_get_ns() };

    let pid = (pid_tgid >> 32) as u32;
    let uid = uid_gid as u32;
    let comm = bpf_get_current_comm().unwrap_or([0; 16]);

    let event = SimpleEvent {
        timestamp_ns: timestamp,
        pid,
        uid,
        comm,
    };

    info!(&ctx, "📊 Simple EXECVE: PID={}, UID={}", pid, uid);

    if let Some(mut entry) = EVENTS.reserve::<SimpleEvent>(0) {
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

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

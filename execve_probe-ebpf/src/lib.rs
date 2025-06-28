// execve_probe-ebpf/src/lib.rs
#![no_std]
#![no_main]

use aya_ebpf::{
    macros::tracepoint,
    programs::TracePointContext,
};

#[tracepoint]
pub fn execve_probe(_ctx: TracePointContext) -> u32 {
    // Ultra-simple - juste retourner 0
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
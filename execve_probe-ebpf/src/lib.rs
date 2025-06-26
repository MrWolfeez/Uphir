#![no_std]
#![no_main]

use aya_ebpf::{
    macros::kprobe,
    programs::ProbeContext,
    EbpfContext,
};
use aya_log_ebpf::info;

#[kprobe]
pub fn execve_probe(ctx: ProbeContext) -> u32 {
    let pid = ctx.pid();
    
    info!(&ctx, "execve detecte! PID={}", pid);
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
        bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::TracePointContext,
};
use shared::{
    ExecveEvent, EXECVE_ARG_LEN, EXECVE_EVENT_ABI_VERSION, EXECVE_EVENT_SIZE, EXECVE_FILENAME_LEN,
    EXECVE_FLAG_ARGS_TRUNCATED, EXECVE_FLAG_FILENAME_TRUNCATED, EXECVE_FLAG_READ_ERROR,
    EXECVE_MAX_ARGS, EXECVE_RESULT_UNKNOWN,
};

const SCRATCH_INDEX: u32 = 0;
const PENDING_EXECVE_MAX_ENTRIES: u32 = 1024;

// Offsets from the Linux sys_enter_execve/sys_exit_execve tracepoint formats.
const SYS_ENTER_EXECVE_FILENAME_OFFSET: usize = 16;
const SYS_ENTER_EXECVE_ARGV_OFFSET: usize = 24;
const SYS_EXIT_EXECVE_RET_OFFSET: usize = 16;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 256, 0);

/// Large events are assembled in map memory, not on the 512-byte BPF stack.
#[map]
static SCRATCH: PerCpuArray<ExecveEvent> = PerCpuArray::with_max_entries(1, 0);

/// Entry data is retained until sys_exit_execve supplies the syscall result.
#[map]
static PENDING_EXECVE: HashMap<u32, ExecveEvent> =
    HashMap::with_max_entries(PENDING_EXECVE_MAX_ENTRIES, 0);

#[tracepoint]
pub fn execve_probe(ctx: TracePointContext) -> u32 {
    let _ = try_execve_enter(ctx);
    0
}

fn try_execve_enter(ctx: TracePointContext) -> Result<(), i64> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };
    let tgid = (pid_tgid >> 32) as u32;
    let uid = uid_gid as u32;

    let filename_ptr: *const u8 = unsafe { ctx.read_at(SYS_ENTER_EXECVE_FILENAME_OFFSET)? };
    let argv_ptr: *const *const u8 = unsafe { ctx.read_at(SYS_ENTER_EXECVE_ARGV_OFFSET)? };
    let event_ptr = SCRATCH.get_ptr_mut(SCRATCH_INDEX).ok_or(-1)?;

    // SAFETY: SCRATCH is per-CPU, the index is fixed and valid, and BPF
    // programs cannot migrate between CPUs during one invocation.
    let event = unsafe { &mut *event_ptr };
    initialize_event(event, timestamp_ns, tgid, uid);
    capture_filename(event, filename_ptr);
    capture_arguments(event, argv_ptr);

    PENDING_EXECVE.insert(&tgid, event, 0)?;
    Ok(())
}

#[tracepoint]
pub fn execve_exit(ctx: TracePointContext) -> u32 {
    let _ = try_execve_exit(ctx);
    0
}

fn try_execve_exit(ctx: TracePointContext) -> Result<(), i64> {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let syscall_ret: i64 = unsafe { ctx.read_at(SYS_EXIT_EXECVE_RET_OFFSET)? };
    let event_ptr = PENDING_EXECVE.get_ptr_mut(&tgid).ok_or(-1)?;

    // SAFETY: this key belongs to the current process and remains valid until
    // it is removed below. No helper mutates PENDING_EXECVE before output.
    let output_result = unsafe {
        (*event_ptr).syscall_ret = syscall_ret;
        EVENTS.output(&*event_ptr, 0)
    };
    let _ = PENDING_EXECVE.remove(&tgid);
    output_result
}

#[inline(always)]
fn initialize_event(event: &mut ExecveEvent, timestamp_ns: u64, pid: u32, uid: u32) {
    // SCRATCH is reused on each CPU. Clear all byte arrays before capture so
    // unused tails never expose bytes left by a previous process.
    unsafe {
        core::ptr::write_bytes(event.filename.as_mut_ptr(), 0, EXECVE_FILENAME_LEN);
        core::ptr::write_bytes(event.argument_lengths.as_mut_ptr(), 0, EXECVE_MAX_ARGS);
        core::ptr::write_bytes(
            event.arguments.as_mut_ptr().cast::<u8>(),
            0,
            EXECVE_MAX_ARGS * EXECVE_ARG_LEN,
        );
    }
    event.abi_version = EXECVE_EVENT_ABI_VERSION;
    event.event_size = EXECVE_EVENT_SIZE as u16;
    event.flags = 0;
    event.timestamp_ns = timestamp_ns;
    event.pid = pid;
    event.uid = uid;
    event.syscall_ret = EXECVE_RESULT_UNKNOWN;
    event.comm = bpf_get_current_comm().unwrap_or([0; 16]);
    event.filename_len = 0;
    event.args_count = 0;
    event.reserved_u8 = 0;
    event.args_total_len = 0;
    event.reserved_u16 = 0;
}

#[inline(always)]
fn capture_filename(event: &mut ExecveEvent, filename_ptr: *const u8) {
    if filename_ptr.is_null() {
        event.flags |= EXECVE_FLAG_READ_ERROR;
        return;
    }

    match unsafe { bpf_probe_read_user_str_bytes(filename_ptr, &mut event.filename) } {
        Ok(bytes) => {
            let length = bytes.len();
            event.filename_len = length as u16;
            if length == EXECVE_FILENAME_LEN - 1 {
                event.flags |= EXECVE_FLAG_FILENAME_TRUNCATED;
            }
        }
        Err(_) => event.flags |= EXECVE_FLAG_READ_ERROR,
    }
}

#[inline(always)]
fn capture_arguments(event: &mut ExecveEvent, argv_ptr: *const *const u8) {
    if argv_ptr.is_null() {
        event.flags |= EXECVE_FLAG_READ_ERROR;
        return;
    }

    // Explicit constant calls are intentional: they make every slot offset
    // obvious to the BPF verifier and avoid an unbounded pointer-walking loop.
    if capture_argument(event, argv_ptr, 0) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 1) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 2) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 3) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 4) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 5) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 6) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 7) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 8) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 9) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 10) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 11) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 12) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 13) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 14) <= 0 {
        return;
    }
    if capture_argument(event, argv_ptr, 15) <= 0 {
        return;
    }

    // A non-null seventeenth pointer proves that the argument list was cut.
    match unsafe { bpf_probe_read_user(argv_ptr.add(EXECVE_MAX_ARGS)) } {
        Ok(next_arg) if !next_arg.is_null() => event.flags |= EXECVE_FLAG_ARGS_TRUNCATED,
        Ok(_) => {}
        Err(_) => event.flags |= EXECVE_FLAG_READ_ERROR,
    }
}

/// Returns 1 when captured, 0 at the argv terminator, and -1 on read failure.
#[inline(always)]
fn capture_argument(event: &mut ExecveEvent, argv_ptr: *const *const u8, index: usize) -> i32 {
    let argument_ptr: *const u8 = match unsafe { bpf_probe_read_user(argv_ptr.add(index)) } {
        Ok(pointer) => pointer,
        Err(_) => {
            event.flags |= EXECVE_FLAG_READ_ERROR;
            return -1;
        }
    };
    if argument_ptr.is_null() {
        return 0;
    }

    match unsafe { bpf_probe_read_user_str_bytes(argument_ptr, &mut event.arguments[index]) } {
        Ok(bytes) => {
            let length = bytes.len();
            event.argument_lengths[index] = length as u8;
            event.args_count = (index + 1) as u8;
            event.args_total_len += length as u16;
            if length == EXECVE_ARG_LEN - 1 {
                event.flags |= EXECVE_FLAG_ARGS_TRUNCATED;
            }
            1
        }
        Err(_) => {
            event.flags |= EXECVE_FLAG_READ_ERROR;
            -1
        }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

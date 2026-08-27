# Uphir event ABI

[Version française](EVENT_ABI.fr.md)

## Issue #17 resolution

[Issue #17](https://github.com/MrWolfeez/Uphir/issues/17) was completed by
commit [`1bba8f6`](https://github.com/MrWolfeez/Uphir/commit/1bba8f6).

Before the fix, the eBPF program and userspace each declared a private
`SimpleEvent`. A third, larger experimental `EdrEvent` existed in `shared`, but
was not used by the RingBuf path. The duplicate active structures could drift
in field order, size, alignment, or padding while still producing plausible
but corrupted security events.

The resolution:

- replaced both private `SimpleEvent` definitions with one
  `shared::ExecveEvent`;
- introduced an explicit ABI version, declared payload size, and reserved
  flags;
- fixed the version 1 layout at 40 bytes with 8-byte alignment;
- added compile-time assertions for size, alignment, and every field offset;
- added a strict userspace parser that supports unaligned RingBuf data and
  rejects truncated prefixes or payloads, unsupported versions, invalid sizes,
  unknown flags, and trailing bytes;
- disabled the `std` default feature when `shared` is compiled for eBPF;
- exposed `event_abi_version` and `event_size_bytes` in eBPF JSON metadata.

This change establishes the ABI foundation required by issue #11. Filename,
argument, and syscall outcome capture remain intentionally outside version 1.

## ABI v2: enriched execve capture

Version 2 is now emitted by the probe. It retains v1 decoding compatibility
and adds:

- a `filename` path with up to 255 useful bytes;
- up to 16 arguments with 95 useful bytes per argument;
- explicit filename and argument lengths;
- flags reporting truncation or a user-memory read error;
- the `sys_exit_execve` result (`0` on success, negative errno on failure).

The probe correlates `sys_enter_execve` and `sys_exit_execve` by TGID. A
per-CPU scratch buffer builds the 1,864-byte payload outside the 512-byte eBPF
stack. Reused buffers are cleared before every capture so bytes from an older
process cannot leak into a later event.

## Source of truth

The shared RingBuf payloads are defined in `shared/src/events.rs`:
`ExecveEventV1` retains the historical layout and `ExecveEvent` is the current
v2 layout. `ParsedExecveEvent` is the version-aware userspace parser result.
Neither component may declare a private copy of these structures.

Historical ABI version 1 has a fixed size of 40 bytes and an alignment of 8
bytes:

| Offset | Size | Field | Meaning |
| ---: | ---: | --- | --- |
| 0 | 2 | `abi_version` | Payload ABI version. |
| 2 | 2 | `event_size` | Complete payload size in bytes. Must be 40 for version 1. |
| 4 | 4 | `flags` | Reserved metadata bits. Must be zero in version 1. |
| 8 | 8 | `timestamp_ns` | Monotonic timestamp from `bpf_ktime_get_ns`. |
| 16 | 4 | `pid` | Thread-group ID at `sys_enter_execve`. |
| 20 | 4 | `uid` | Real user ID at `sys_enter_execve`. |
| 24 | 16 | `comm` | Current kernel task name, NUL-padded and limited to `TASK_COMM_LEN`. |

Version 2 is 1,864 bytes with an alignment of 8 bytes:

| Offset | Size | Field | Meaning |
| ---: | ---: | --- | --- |
| 0 | 2 | `abi_version` | Version 2. |
| 2 | 2 | `event_size` | Complete size: 1,864 bytes. |
| 4 | 4 | `flags` | Filename/argument truncation or read error. |
| 8 | 8 | `timestamp_ns` | Monotonic timestamp at syscall entry. |
| 16 | 4 | `pid` | Process TGID. |
| 20 | 4 | `uid` | Real UID. |
| 24 | 8 | `syscall_ret` | Result observed at `sys_exit_execve`. |
| 32 | 16 | `comm` | Task name before the exec transition. |
| 48 | 2 | `filename_len` | Useful filename byte length. |
| 50 | 1 | `args_count` | Number of captured arguments. |
| 52 | 2 | `args_total_len` | Sum of argument lengths. |
| 56 | 256 | `filename` | Bounded NUL-terminated path. |
| 312 | 16 | `argument_lengths` | Length of each of the 16 slots. |
| 328 | 1,536 | `arguments` | 16 slots of 96 bytes. |

`comm` deliberately remains the previous task name. The filename and `argv`
describe the requested new execution, while `syscall_ret` records whether it
succeeded.

## Encoding and compatibility

The payload uses the native byte order of the kernel and userspace running on
the same machine. It is an in-memory kernel/userspace ABI, not a persistent or
network serialization format.

Userspace accepts a complete v1 or v2 payload and rejects:

- a prefix shorter than four bytes;
- an unsupported ABI version;
- a declared size inconsistent with the announced version;
- flag bits unsupported by that version;
- a truncated payload;
- trailing bytes;
- inconsistent lengths, counters, or reserved fields;
- a v2 event emitted before the syscall result is known.

Any incompatible layout change must increment `EXECVE_EVENT_ABI_VERSION` and
add an explicit parser for the new version. Reusing version 1 with different
field offsets or meanings is not allowed.

## ABI v1 validation

The implementation was validated with:

```bash
cargo test --workspace
cargo clippy -p shared --no-default-features --features ebpf -- -D warnings
cargo build
```

Observed results:

- all 8 ABI tests passed;
- the strict `no_std` Clippy check passed;
- the userspace and eBPF builds passed;
- the generated object was an `EM_BPF` ELF containing the tracepoint program,
  `EVENTS` RingBuf map, BTF sections, and `Dual MIT/GPL` license;
- a root kernel smoke test attached `sys_enter_execve` and captured 86 events
  in 13.4 seconds;
- received JSON events reported `event_abi_version: 1` and
  `event_size_bytes: 40`;
- shutdown with `Ctrl-C` was clean and no RingBuf payload was rejected.

## ABI v2 validation

Successful automated checks:

```bash
cargo test --workspace
cargo clippy -p shared --no-default-features --features ebpf -- -D warnings
cd execve_probe-ebpf
cargo clippy --release --target bpfel-unknown-none -- -D warnings
cargo build --release --target bpfel-unknown-none
```

- 14 ABI tests and 2 JSON formatting tests pass;
- strict userspace and eBPF Clippy checks pass;
- the root workspace build passes;
- the ELF contains `execve_probe`, `execve_exit`, `EVENTS`, `SCRATCH`, and
  `PENDING_EXECVE`, together with its BTF sections.

The root kernel smoke test also passed:

- the verifier accepted both programs;
- `sys_enter_execve` and `sys_exit_execve` attached successfully;
- 101 ABI v2 events were received in 8.6 seconds;
- observed executable paths and arguments were coherent;
- successful executions reported `syscall_result: 0`;
- failed `PATH` candidates reported `syscall_result: -2` and `errno: 2`;
- inspected events had `capture_flags: 0`, with no read error or truncation;
- shutdown with `Ctrl-C` was clean.

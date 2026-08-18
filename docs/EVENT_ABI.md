# Uphir event ABI

[Version française](EVENT_ABI.fr.md)

## Source of truth

The RingBuf payload shared by the eBPF program and userspace is
`shared::ExecveEvent`, defined in `shared/src/events.rs`. Neither side may
declare a private copy of this structure.

ABI version 1 has a fixed size of 40 bytes and an alignment of 8 bytes. The
layout is enforced at compile time and covered by userspace tests.

| Offset | Size | Field | Meaning |
| ---: | ---: | --- | --- |
| 0 | 2 | `abi_version` | Payload ABI version. Version 1 is currently supported. |
| 2 | 2 | `event_size` | Complete payload size in bytes. Must be 40 for version 1. |
| 4 | 4 | `flags` | Reserved metadata bits. Must be zero in version 1. |
| 8 | 8 | `timestamp_ns` | Monotonic timestamp from `bpf_ktime_get_ns`. |
| 16 | 4 | `pid` | Thread-group ID at `sys_enter_execve`. |
| 20 | 4 | `uid` | Real user ID at `sys_enter_execve`. |
| 24 | 16 | `comm` | Current kernel task name, NUL-padded and limited to `TASK_COMM_LEN`. |

`comm` can still describe the process before the new executable replaces it.
Executable filename and argument capture are tracked separately in issue #11.

## Encoding and compatibility

The payload uses the native byte order of the kernel and userspace running on
the same machine. It is an in-memory kernel/userspace ABI, not a persistent or
network serialization format.

Userspace accepts only a complete version 1 payload. It rejects:

- a prefix shorter than four bytes;
- an unsupported ABI version;
- a declared size other than 40 bytes;
- unsupported flag bits;
- a truncated payload;
- trailing bytes.

Any incompatible layout change must increment `EXECVE_EVENT_ABI_VERSION` and
add an explicit parser for the new version. Reusing version 1 with different
field offsets or meanings is not allowed.

## Validation

Run:

```bash
cargo test -p shared
cargo build
```

The tests check size, alignment, every field offset, valid unaligned parsing,
and all rejection paths. The complete build compiles the same type for the
`bpfel-unknown-none` target with `std` disabled.

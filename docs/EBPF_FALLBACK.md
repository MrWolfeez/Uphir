# Robust eBPF loading and `/proc` fallback

This document describes the implementation of
[issue #12](https://github.com/MrWolfeez/Uphir/issues/12). Backend selection no
longer relies on the assumption that “UID 0 means eBPF is available”: automatic
mode performs the complete initialization before announcing the active
backend.

## CLI modes

```bash
# Auto: complete eBPF attempt, then environment fallback when necessary
./target/debug/execve_probe
./target/debug/execve_probe --mode auto

# Strict eBPF: no silent degradation
sudo ./target/debug/execve_probe --mode ebpf

# Explicit /proc: do not attempt eBPF
./target/debug/execve_probe --mode proc

# The same modes are available with the dashboard
./target/debug/execve_probe --dashboard --mode auto
```

| Mode | Successful initialization | `Environment` error | `Bug` error |
|---|---|---|---|
| `auto` | eBPF | `/proc` fallback | exit 1 |
| `ebpf` | eBPF | exit 1 | exit 1 |
| `proc` | not attempted | not applicable | not applicable |

## Atomic initialization

`init_ebpf()` must complete every stage below before the program reports that
the backend is operational:

1. parse the embedded eBPF object and create its maps;
2. find, type-check, load, and attach `execve_probe` to
   `sys_enter_execve`;
3. find, type-check, load, and attach `execve_exit` to
   `sys_exit_execve`;
4. take the `EVENTS` map and open it as a RingBuf.

Every error contains the exact stage, its category, and the Aya cause chain
down to the system error. The “eBPF backend operational” message therefore
proves that the whole sequence succeeded instead of inferring availability
from the effective UID.

The returned runtime owns the RingBuf and keeps the `Ebpf` object alive. Aya
stores attached links in the programs and detaches them through their `Drop`
implementation. RAII therefore cleans up a partial initialization; no manual
cleanup path is required.

## Error categories

Automatic fallback is limited to known `Environment` failures:

- insufficient permissions or capabilities;
- a BPF syscall rejected by the kernel;
- map creation or opening rejected by the host;
- a program rejected by the verifier;
- an unavailable tracepoint;
- BTF loading rejected by the environment.

`Bug` failures stop the process even in `auto` mode so a broken binary or eBPF
object is never hidden behind `/proc`:

- an embedded program is missing or has the wrong type;
- the `EVENTS` map is missing or has the wrong type;
- malformed object, BTF, or relocation data;
- an impossible internal backend-decision state;
- an unknown failure that does not match a known environment limitation.

The effective UID does not participate in the decision. It is used only to add
a root or BPF/PERFMON capability hint after an environment error.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | normal operation, including a successful automatic fallback |
| `1` | runtime failure, internal failure, or unavailable required eBPF |
| `2` | invalid CLI arguments |

## Dashboard `/proc` event stream

The dashboard receives the already selected backend and does not repeat
initialization. In `/proc` mode, a producer polls every 500 ms and sends
normalized `process_observed` events through the same dashboard channel used by
eBPF. The header warns that these are approximate observations: a process can
start and exit between polls, and `/proc` cannot provide the exact `execve`
time or result. Closing the dashboard signals the producer to stop cleanly.
See [issue #9](https://github.com/MrWolfeez/Uphir/issues/9).

## Validation

Automated checks completed:

- `cargo test --workspace`: 15 userspace and 14 ABI tests passed;
- `cargo build`: userspace and the eBPF object built successfully;
- strict Clippy passed for the `no_std` ABI and eBPF target;
- userspace Clippy was checked while explicitly allowing historical lint
  families already tracked by #14.

Validated unprivileged scenarios:

- `--mode auto` actually attempts eBPF, classifies the map-creation `EPERM` as
  `Environment`, and selects `/proc`;
- `--mode ebpf` exits with code 1 and reports the stage and system cause;
- `--mode proc` does not attempt eBPF;
- an invalid mode exits with code 2;
- `--help` exits with code 0 and documents all three modes.

The explicit-eBPF root smoke test passed on the host machine:

- complete initialization preceded the “backend operational” message;
- `sys_enter_execve`, `sys_exit_execve`, and `EVENTS` were ready;
- `/bin/echo uphir-smoke-ebpf` and `/usr/bin/true` were captured with ABI v2,
  `syscall_result: 0`, and `capture_flags: 0`;
- 23 events were received in 7.8 seconds;
- shutdown with `Ctrl-C` was clean.

The automatic-mode root smoke test also passed:

- `--mode auto` completed initialization and selected eBPF;
- no `/proc` fallback message was emitted;
- coherent ABI v2 events were received with `capture_flags: 0`;
- 19 events were captured in 3.6 seconds;
- shutdown with `Ctrl-C` was clean.

Both root paths, the unprivileged fallback, and the CLI exit codes are now
validated for closing issue #12.

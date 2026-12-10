![Uphir logo](assets/logofull.png)
![Uphir wordmark](assets/typo.png)

# Uphir EDR Probe

Real-time Linux process execution monitoring with Rust, Aya, eBPF, and a
`/proc` fallback.

[English](README.md) | [Français](README.fr.md)

## Project status

Uphir is currently a functional prototype, not yet a production-ready EDR
agent.

The following behavior has been validated on Linux:

- the eBPF object builds reproducibly with the toolchain pinned by the project;
- the programs load into the kernel and attach to `sys_enter_execve` and
  `sys_exit_execve`;
- events are transferred to userspace through a RingBuf;
- ABI v2 exports the requested executable path, argv, syscall outcome,
  timestamp, PID, UID, and the pre-exec 16-byte process `comm` as JSON;
- truncation and failures while reading user memory are explicitly reported;
- automatic mode declares eBPF operational only after the object, both
  tracepoints, and the RingBuf are ready;
- an environmental initialization failure falls back to `/proc`, while
  explicit eBPF mode exits with an actionable error;
- root smoke tests captured valid ABI v2 events in both `auto` and explicit
  `ebpf` modes and stopped cleanly.

Capture is intentionally bounded to 16 arguments and 95 useful bytes per
argument. Truncation flags make any loss visible. The current probe covers
`execve`, but not `execveat`; see the [event ABI documentation](docs/EVENT_ABI.md).

## Prerequisites

- Linux with eBPF support
- `rustup`
- `bpf-linker 0.11.0`

The compatible Rust nightly and required components are pinned in
[`rust-toolchain.toml`](rust-toolchain.toml).

Install the official `bpf-linker` binary with `cargo-binstall`:

```bash
cargo install cargo-binstall
cargo binstall bpf-linker@0.11.0
```

## Build and run

The userspace program and eBPF object are built together:

```bash
cargo build
```

The default `auto` mode attempts the complete eBPF initialization and falls
back to `/proc` only for an environmental limitation:

```bash
sudo ./target/debug/execve_probe
# Without the required privileges, the same command falls back to /proc.
./target/debug/execve_probe
```

Require eBPF or select `/proc` explicitly:

```bash
sudo ./target/debug/execve_probe --mode ebpf
./target/debug/execve_probe --mode proc
```

Start the terminal dashboard with any of the same modes:

```bash
sudo ./target/debug/execve_probe --dashboard
./target/debug/execve_probe --dashboard --mode proc
```

Exit code `0` means normal operation (including a successful automatic
fallback), `1` reports a runtime or required-eBPF failure, and `2` reports
invalid CLI arguments. See the [backend selection documentation](docs/EBPF_FALLBACK.md).

The `/proc` dashboard data path is not complete yet; see [issue
#9](https://github.com/MrWolfeez/Uphir/issues/9).

## Example output

```json
{
  "category": "EBPF_REALTIME",
  "event_type": "execve",
  "metadata": {
    "capture": {
      "capture_flags": 0,
      "captured_args_bytes": 9,
      "captured_args_count": 2
    },
    "event_abi_version": 2,
    "event_size_bytes": 1864
  },
  "process": {
    "args": ["status"],
    "args_truncated": false,
    "capture_error": false,
    "comm_before_exec": "fish",
    "command": "git",
    "errno": null,
    "exec_succeeded": true,
    "executable": "/usr/bin/git",
    "filename_truncated": false,
    "full_command": "git status",
    "pid": 1234,
    "syscall_result": 0,
    "uid": 1000
  },
  "source": "ebpf_kernel"
}
```

## Architecture

```text
             Linux kernel
                  │
    sys_enter_execve + sys_exit_execve
                  │
          Aya eBPF programs
                  │
       shared ExecveEvent ABI v2
                  │
               RingBuf
                  │
        Rust/Tokio userspace
           │             │
       JSON output   TUI dashboard

Automatic environment fallback: /proc polling → normalized JSON
```

The eBPF build is performed by `aya-build` from `execve_probe/build.rs`. The
resulting ELF object is copied into Cargo's `OUT_DIR` and embedded in the
userspace executable at compile time. Runtime behavior therefore does not
depend on an external object under `target/bpfel-unknown-none`.

## Repository layout

```text
Uphir/
├── execve_probe/       # Userspace loader, collectors, JSON output, and TUI
├── execve_probe-ebpf/  # Kernel eBPF program
├── shared/             # Types intended to be shared by both sides
├── docs/               # Technical reports and project documentation
├── Cargo.toml          # Workspace configuration
└── rust-toolchain.toml # Pinned Rust nightly
```

## Development validation

```bash
cargo build
cargo test --workspace
```

The workspace currently runs 14 shared ABI/parsing tests and 17 userspace
backend-policy, CLI, JSON, and dashboard tests. [GitHub Actions CI](.github/workflows/ci.yml)
runs formatting, the userspace and eBPF build, workspace tests, strict Clippy
checks, ELF inspection, `cargo audit`, and Gitleaks on pull requests and pushes
to `main`. Dependabot checks Cargo and GitHub Actions dependencies weekly.

The linker can emit `no embedded bitcode` warnings for intermediate metadata
objects. These warnings do not prevent generation of the validated Linux BPF
ELF artifact.

## Roadmap

Completed foundation:

- [Shared, versioned event ABI
  (#17)](https://github.com/MrWolfeez/Uphir/issues/17)
- [Capture execve filename, arguments, and outcome
  (#11)](https://github.com/MrWolfeez/Uphir/issues/11)
- [Add graceful eBPF loading and automatic `/proc` fallback
  (#12)](https://github.com/MrWolfeez/Uphir/issues/12)
- [Automated tests and CI for userspace and eBPF
  (#10)](https://github.com/MrWolfeez/Uphir/issues/10)

Remaining implementation roadmap (tracked in GitHub Issues):

1. **P1 — Dashboard fallback:** [Implement `/proc` event streaming in the
   dashboard (#9)](https://github.com/MrWolfeez/Uphir/issues/9).
2. **P1 — Event reliability:** [Add RingBuf backpressure and accurate
   performance metrics (#13)](https://github.com/MrWolfeez/Uphir/issues/13).
3. **P1 — Process context:** [Enrich process events with execution context
   (#18)](https://github.com/MrWolfeez/Uphir/issues/18).
4. **P1 — Detection:** [Build reliable event filtering and risk classification
   (#19)](https://github.com/MrWolfeez/Uphir/issues/19), after event enrichment.

Release readiness and maintenance:

- **P2 — Required before a production claim:** [Least-privilege deployment and
  production packaging (#20)](https://github.com/MrWolfeez/Uphir/issues/20).
- **P2 — Maintenance:** [Clean up technical debt and complete project
  documentation (#14)](https://github.com/MrWolfeez/Uphir/issues/14).

Separate planning track: a read-only engineering cockpit for understanding
the project is being scoped as a companion app, outside the EDR runtime. Its
initial requirements are in
[`docs/DEVELOPMENT_COCKPIT.fr.md`](docs/DEVELOPMENT_COCKPIT.fr.md); implementation
will be handled separately.

See all [open Uphir issues](https://github.com/MrWolfeez/Uphir/issues).

## Technical report

The complete build failure analysis, environment changes, source changes, and
validation results are recorded in
[`docs/CORRECTION_BUILD_EBPF.md`](docs/CORRECTION_BUILD_EBPF.md).

The versioned kernel/userspace event contract is documented in
[`docs/EVENT_ABI.md`](docs/EVENT_ABI.md).

The automatic fallback policy, initialization stages, error categories, and
exit codes are documented in [`docs/EBPF_FALLBACK.md`](docs/EBPF_FALLBACK.md).

## Security notice

This prototype observes process execution and currently requires root to load
its eBPF program. Review the code and deployment environment before using it on
a sensitive system. Least-privilege deployment is tracked in [issue
#20](https://github.com/MrWolfeez/Uphir/issues/20).

Please report vulnerabilities privately as described in the
[security policy](SECURITY.md).

## License

Except for the eBPF code, Uphir is distributed under the terms of either the
[MIT license](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your
option.

The eBPF code in `execve_probe-ebpf` is distributed under the terms of either
the [GNU General Public License version 2](LICENSE-GPL2) or the
[MIT license](LICENSE-MIT), at your option. The generated eBPF object declares
`Dual MIT/GPL` to the Linux kernel.

Unless explicitly stated otherwise, contributions intentionally submitted for
inclusion in Uphir are licensed under the same terms as the component they
modify, without additional terms or conditions.

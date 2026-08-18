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
- the program loads into the kernel and attaches to `sys_enter_execve`;
- events are transferred to userspace through a RingBuf;
- timestamp, PID, UID, and the 16-byte process `comm` are exported as JSON;
- non-root execution selects the `/proc` collector;
- a real smoke test captured 170 events in 33.6 seconds and stopped cleanly.

Current eBPF events do **not** capture the requested executable path or argv
yet. Consequently, the JSON output currently uses `"executable": "unknown"`
and an empty `args` array. See the [roadmap](#roadmap).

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

Run with root privileges to load and attach the eBPF program:

```bash
sudo ./target/debug/execve_probe
```

Run without root to use the current `/proc` fallback:

```bash
./target/debug/execve_probe
```

Start the terminal dashboard:

```bash
sudo ./target/debug/execve_probe --dashboard
```

The `/proc` dashboard data path is not complete yet; see [issue
#9](https://github.com/MrWolfeez/Uphir/issues/9).

## Example output

```json
{
  "category": "EBPF_REALTIME",
  "event_type": "execve",
  "process": {
    "args": [],
    "args_truncated": false,
    "command": "battery.sh",
    "executable": "unknown",
    "full_command": "battery.sh",
    "pid": 396391,
    "uid": 1000
  },
  "source": "ebpf_kernel"
}
```

## Architecture

```text
             Linux kernel
                  │
       sys_enter_execve tracepoint
                  │
          Aya eBPF program
                  │
               RingBuf
                  │
        Rust/Tokio userspace
           │             │
       JSON output   TUI dashboard

Non-root fallback: /proc polling → normalized JSON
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
cargo test
```

`cargo test` currently validates compilation but executes no meaningful unit
tests. Adding tests and CI is tracked in [issue
#10](https://github.com/MrWolfeez/Uphir/issues/10).

The linker can emit `no embedded bitcode` warnings for intermediate metadata
objects. These warnings do not prevent generation of the validated Linux BPF
ELF artifact.

## Roadmap

Completed foundation:

- [Shared, versioned event ABI
  (#17)](https://github.com/MrWolfeez/Uphir/issues/17)

Highest-priority work:

1. [Capture execve filename, arguments, and outcome
   (#11)](https://github.com/MrWolfeez/Uphir/issues/11)
2. [Add graceful eBPF loading and automatic `/proc` fallback
   (#12)](https://github.com/MrWolfeez/Uphir/issues/12)
3. [Add automated tests and CI
   (#10)](https://github.com/MrWolfeez/Uphir/issues/10)

See all [open Uphir issues](https://github.com/MrWolfeez/Uphir/issues).

## Technical report

The complete build failure analysis, environment changes, source changes, and
validation results are recorded in
[`docs/CORRECTION_BUILD_EBPF.md`](docs/CORRECTION_BUILD_EBPF.md).

The versioned kernel/userspace event contract is documented in
[`docs/EVENT_ABI.md`](docs/EVENT_ABI.md).

## Security notice

This prototype observes process execution and currently requires root to load
its eBPF program. Review the code and deployment environment before using it on
a sensitive system. Least-privilege deployment is tracked in [issue
#20](https://github.com/MrWolfeez/Uphir/issues/20).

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

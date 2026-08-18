# Uphir eBPF Build Fix

[English](CORRECTION_BUILD_EBPF.md) | [Français](CORRECTION_BUILD_EBPF.fr.md)

Intervention date: August 18, 2026

## Summary

The build failure was not primarily caused by the probe source code. The
repository did not pin its build environment, so the Rust nightly compiler,
the LLVM version used by `rustc`, and the LLVM generation expected by
`bpf-linker` were no longer compatible.

The previous machine happened to have a working combination of tools, but that
combination was not recorded in the repository or validated by CI. A new
installation could therefore select different versions and fail while
translating LLVM bitcode to BPF, notably around `memset`.

The corrected build is reproducible:

- Rust nightly is pinned in the repository;
- `bpf-linker` is aligned with the same LLVM generation;
- the eBPF probe is built automatically by `cargo build`;
- the eBPF object is embedded in the userspace executable;
- no manual compilation or copying of a `.so` file is required.

## Confirmed root cause

### State before the fix

| Component | Observed state | Consequence |
| --- | --- | --- |
| Repository toolchain | No `rust-toolchain.toml` | Each machine could use a different nightly |
| Local Rust override | `nightly-2025-01-15` | `rustc` generated bitcode with LLVM 19.1.6 |
| System LLVM | LLVM 22.1.2 | A locally built linker could select another LLVM generation |
| `bpf-linker` | Version 0.11.0, LLVM 23 generation | Incompatible with LLVM 19 bitcode |
| eBPF build | Separate command and conditional `.so` copy | The userspace build depended on an old external artifact |

This explains why the project worked on a different machine but failed in the
current environment.

### Correction to the proxy proposal

The LLVM mismatch diagnosis was correct, but the suggested
`rust-llvm-19` proxy feature does not apply to `bpf-linker 0.11.0`. Proxy
mode was removed in this release.

The implemented solution is:

1. use the Rust nightly expected by `bpf-linker 0.11.0`;
2. install the official binary for that release;
3. pin the compatible nightly in the repository.

References:

- [Official bpf-linker 0.11.0 release](https://github.com/aya-rs/bpf-linker/releases/tag/v0.11.0)
- [Official bpf-linker documentation](https://github.com/aya-rs/bpf-linker)

## Machine-level actions

### 1. Remove the stale local override

The `nightly-2025-01-15` override, which selected LLVM 19.1.6, was removed
from the project directory:

```bash
rustup override unset
```

Rust selection now comes from the versioned `rust-toolchain.toml` file.

### 2. Install the compatible nightly

The following toolchain was installed:

```text
nightly-2026-08-12
rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)
LLVM 23.1.0
```

Equivalent installation command:

```bash
rustup toolchain install nightly-2026-08-12 \
  --profile minimal \
  --component rust-src \
  --component rustfmt \
  --component clippy
```

### 3. Install `bpf-linker`

The official Linux x86_64 binary for `bpf-linker 0.11.0` was downloaded,
verified, and installed as `~/.cargo/bin/bpf-linker`.

SHA-256 of the archive used during the intervention:

```text
10f62ba9ab7e544d538370552660efcb4f1a19153d5752bbf0f6b51f3bada450
```

The binary from the official v0.11.0 archive currently reports
`bpf-linker 0.0.0` through `bpf-linker --version`. The release origin and
archive hash were therefore verified directly.

### 4. Build the probe in isolation

Before changing the Cargo pipeline, the probe was built directly with the new
nightly/linker pair:

```bash
cd execve_probe-ebpf
cargo build --target bpfel-unknown-none
```

The build completed without the previous `memset` error.

## Repository changes

### `rust-toolchain.toml`

A new file pins the Rust environment:

```toml
[toolchain]
channel = "nightly-2026-08-12"
components = ["rust-src", "rustfmt", "clippy"]
profile = "minimal"
```

When `cargo` or `rustc` runs inside the project, `rustup` automatically
selects this version.

### Root `Cargo.toml`

Changes:

- added `default-members = ["execve_probe", "shared"]`;
- added `aya-build = 0.2.0`;
- added `cargo_metadata = 0.23.0`.

The eBPF crate remains a workspace member, but the root build no longer tries
to compile it as a normal Linux userspace program. `aya-build` compiles it
specifically for `bpfel-unknown-none`.

### `execve_probe/build.rs`

The old build script looked for:

```text
../target/bpfel-unknown-none/debug/libexecve_probe_ebpf.so
```

It copied the file only if it already existed. The userspace build therefore
depended on an earlier manual build and could silently reuse a stale artifact.

The new build script:

- finds the `execve_probe-ebpf` package through Cargo metadata;
- builds it with `aya-build`;
- selects `nightly-2026-08-12`;
- creates an optimized `bpfel-unknown-none` artifact;
- copies the resulting object into Cargo's `OUT_DIR`.

### `execve_probe-ebpf/Cargo.toml`

The probe is now declared as an eBPF binary:

```toml
autolib = false

[[bin]]
name = "execve_probe_ebpf"
path = "src/lib.rs"
```

This matches the `aya-build` workflow, which builds binary targets and
collects their artifacts.

### `execve_probe-ebpf/src/lib.rs`

Changes:

- retrieve the command name directly with `bpf_get_current_comm()`;
- remove the manual `copy_from_slice`, which could produce problematic
  memory operations in eBPF bitcode;
- replace `static mut EVENTS` with `static EVENTS`, because `RingBuf`
  already provides the required interior mutability;
- keep `timestamp_ns`, `pid`, `uid`, and `comm` in the userspace event.

### `execve_probe/src/main.rs`

The eBPF object is now included from `OUT_DIR`:

```rust
include_bytes_aligned!(concat!(env!("OUT_DIR"), "/execve_probe_ebpf"))
```

Runtime mode detection no longer looks for a file under
`target/bpfel-unknown-none/debug`. That check was incorrect because the
object is embedded in the executable at build time.

The current selection behavior is:

- root: attempt to run in eBPF mode;
- non-root: use the `/proc` fallback.

Graceful fallback after an eBPF loading failure is planned in
[issue #12](https://github.com/MrWolfeez/Uphir/issues/12).

### `Cargo.lock`

The lockfile records the dependencies required by `aya-build` and
`cargo_metadata`. This prevents Cargo from silently selecting different
versions on another machine.

### README files

The repository now uses English as its primary documentation language:

- `README.md`: English;
- `README.fr.md`: French;
- each file contains a language switch;
- build instructions use the single `cargo build` workflow.

## Final validation

### Full build

```bash
cargo build
```

Result: the userspace program and eBPF probe both build successfully. The
previous `memset` failure is gone.

### Cargo tests

```bash
cargo test
```

Result: successful compilation of all test targets. The project currently
executes no meaningful unit tests; this work is tracked in
[issue #10](https://github.com/MrWolfeez/Uphir/issues/10).

### eBPF object inspection

The generated artifact was inspected with `file` and `readelf`.

```text
ELF 64-bit LSB relocatable, eBPF
Machine: Linux BPF
```

Expected elements are present:

- `tracepoint` section;
- `maps` section;
- `.BTF` and `.BTF.ext` sections;
- `execve_probe` symbol;
- `EVENTS` symbol.

### Non-root smoke test

The binary starts without root and selects the `/proc` mode:

```text
eBPF requires root privileges
/proc mode enabled
```

### Kernel smoke test

The real root test completed successfully:

- the eBPF object loaded into the kernel;
- the `sys_enter_execve` tracepoint attached;
- RingBuf events reached userspace;
- PID, UID, and `comm` contained data;
- 170 events were captured in 33.6 seconds;
- Ctrl-C stopped the program cleanly;
- no LLVM, `memset`, verifier, or kernel loading error occurred.

Current output still shows:

```json
{
  "args": [],
  "executable": "unknown"
}
```

Capturing the requested executable path, argv, and syscall result is tracked in
[issue #11](https://github.com/MrWolfeez/Uphir/issues/11).

## Installation on another machine

From the root of a clean clone:

```bash
# Install rustup first if necessary, then:
cargo install cargo-binstall
cargo binstall bpf-linker@0.11.0

# rustup automatically reads rust-toolchain.toml
cargo build

# Run the eBPF collector
sudo ./target/debug/execve_probe
```

Useful checks:

```bash
rustup show active-toolchain
rustc --version --verbose
command -v bpf-linker
```

Expected Rust values are `nightly-2026-08-12` and `LLVM 23.1.0`.

## Remaining non-blocking warnings

The build can still report:

- `ignoring ... no embedded bitcode` messages from `bpf-linker` for
  metadata or intermediate objects;
- an unused `monitor` variable in the dashboard path;
- unused fields in `dashboard.rs`.

These warnings did not cause the LLVM failure and do not prevent generation of
a valid eBPF object.

Formatting is not yet consistent across all historical source files. Files
changed by the build correction were formatted, but
`cargo fmt --all -- --check` still reports differences elsewhere. Cleanup is
tracked in [issue #14](https://github.com/MrWolfeez/Uphir/issues/14).

## Inactive historical files

The following files still contain old paths or build strategies:

- `execve_probe/build.rs.disabled`;
- `execve_probe/src/main.rs.ebpf_2.2.1`;
- several `*.backup` files.

Cargo does not use these files. They were preserved to avoid deleting project
history, but they do not describe the active pipeline.

## Conclusion

The root cause was environmental: the repository did not pin the
Rust/LLVM/linker combination. The corrected build no longer depends on the
previous state of a machine or on an old `.so` file under `target`.

The active build path is now:

```text
cargo build
    -> execve_probe/build.rs
    -> aya-build
    -> nightly-2026-08-12 / LLVM 23.1
    -> bpf-linker 0.11.0
    -> eBPF ELF object in OUT_DIR
    -> object embedded in execve_probe
```

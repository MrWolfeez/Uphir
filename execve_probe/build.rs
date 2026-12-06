use anyhow::{anyhow, Context as _};
use aya_build::Toolchain;

fn main() -> anyhow::Result<()> {
    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("failed to read Cargo metadata")?;

    let ebpf_package = packages
        .into_iter()
        .find(|package| package.name.as_str() == "execve_probe-ebpf")
        .ok_or_else(|| anyhow!("execve_probe-ebpf package not found"))?;

    let root_dir = ebpf_package
        .manifest_path
        .parent()
        .ok_or_else(|| anyhow!("execve_probe-ebpf manifest has no parent directory"))?;
    let ebpf_package = aya_build::Package {
        name: ebpf_package.name.as_str(),
        root_dir: root_dir.as_str(),
        ..Default::default()
    };

    aya_build::build_ebpf([ebpf_package], Toolchain::Custom("nightly-2026-08-12"))
}

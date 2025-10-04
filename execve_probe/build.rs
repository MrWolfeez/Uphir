use std::env;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    
    println!("cargo:rerun-if-changed=../target/bpfel-unknown-none/debug/libexecve_probe_ebpf.so");
    
    let ebpf_path = "../target/bpfel-unknown-none/debug/libexecve_probe_ebpf.so";
    if std::path::Path::new(ebpf_path).exists() {
        std::fs::copy(
            ebpf_path,
            out_dir.join("libexecve_probe_ebpf.so")
        ).expect("Failed to copy eBPF file");
    }
}

![Logo du projet](assets/logofull.png)
![Logo du projet](assets/typo.png)



# 🚀 EDR Probe - Détecteur eBPF Temps Réel

**Système de surveillance d'exécution de processus avec eBPF kernel + fallback intelligent**

## 🎯 Vue d'ensemble

EDR hybride capturant les événements `execve` en temps réel via eBPF ou /proc selon les capacités système.

Le diagnostic détaillé et la liste complète des corrections sont disponibles dans
[`docs/CORRECTION_BUILD_EBPF.md`](docs/CORRECTION_BUILD_EBPF.md).

## Prérequis

- `rustup` (la nightly compatible est verrouillée dans `rust-toolchain.toml`)
- `bpf-linker 0.11.0`, installé depuis le binaire officiel :

```bash
cargo install cargo-binstall
cargo binstall bpf-linker@0.11.0
```

### Architecture
```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Kernel eBPF   │───▶│  Mode Hybride    │───▶│   JSON Output   │
│ sys_enter_execve│    │   Intelligent    │    │   Enterprise    │
└─────────────────┘    └──────────────────┘    └─────────────────┘
         │                       │                       │
    RingBuf 32B            Détection Auto           Métadonnées
         │                       │                       │
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Fallback      │    │   ProcessMonitor │    │    Events       │
│   /proc/cmdline │    │   Arguments      │    │   cpuUsage.sh   │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

## ⚡ Demo Rapide

```bash
# 1. Build
cargo build

# 2. Run (auto-détection eBPF vs /proc)
sudo ./target/debug/execve_probe

# 3. Output temps réel
{"timestamp":"2025-07-15T21:02:48Z","event_type":"execve","source":"ebpf_kernel","process":{"pid":1789806,"command":"code"}}
```

## 🏗️ Stack Technique

| Layer | Tech | Rôle |
|-------|------|------|
| **Kernel** | eBPF + Aya | Tracepoint sys_enter_execve |
| **User** | Rust + Tokio | Mode hybride + JSON |
| **Comm** | RingBuf | Kernel→User 0-copy |
| **Fallback** | /proc parsing | Arguments complets |

## 📊 Fonctionnalités Clés

- **🎯 Mode eBPF** : Capture kernel nanoseconde
- **📊 Mode /proc** : Fallback avec args complets  
- **🧠 Auto-détection** : Root + capabilities
- **📈 JSON unifié** : Format enterprise
- **⚡ Performance** : 10-50 events/sec

## 🔧 Architecture Code

```rust
// Détection intelligente
match detect_best_mode() {
    EBpf => run_ebpf_mode(),    // RingBuf temps réel
    ProcFs => run_proc_mode(),  // Polling /proc
}

// eBPF SimpleEvent (32 bytes)
struct SimpleEvent {
    timestamp_ns: u64,
    pid: u32, uid: u32,
    comm: [u8; 16],
}
```

## 🎯 Résultats

**Capture réussie :**
- ✅ `cpuUsage.sh`, `code`, `sh` détectés
- ✅ 54 events en 6.3s (mode eBPF)
- ✅ JSON enterprise avec métadonnées
- ✅ Fallback gracieux /proc→eBPF

**Performance :**
- Latence : <1ms (eBPF) vs 500ms (proc)
- Memory : 32B/event (stack-friendly)
- CPU : Minimal overhead

## 🏆 Niveau Atteint

**EDR Enterprise avec :**
- Architecture kernel/userspace complète
- eBPF Rust + Aya framework maîtrisé  
- Mode hybride intelligent production-ready
- Output JSON structuré + métadonnées

---
**⚡ Surveillance système temps réel - eBPF + Rust + Intelligence hybride ⚡**

# Correction du build eBPF d'Uphir

[English](CORRECTION_BUILD_EBPF.md) | [Français](CORRECTION_BUILD_EBPF.fr.md)

Date de l'intervention : 18 août 2026

## Résumé

Le problème de compilation ne venait pas principalement du code de la sonde. Il venait d'un environnement de compilation non verrouillé : la version de Rust nightly, la version de LLVM utilisée par `rustc` et celle attendue par `bpf-linker` n'étaient plus compatibles.

L'ancienne machine possédait une combinaison d'outils qui fonctionnait, mais cette combinaison n'était décrite ni dans le dépôt ni dans une CI. Une nouvelle installation pouvait donc sélectionner des versions différentes et provoquer des erreurs LLVM, notamment autour de `memset`.

La correction rend maintenant le build reproductible :

- Rust nightly est verrouillé dans le dépôt ;
- `bpf-linker` est aligné sur la même génération LLVM ;
- la sonde eBPF est compilée automatiquement par `cargo build` ;
- l'objet eBPF est embarqué dans le binaire userspace ;
- il n'est plus nécessaire de compiler ou copier manuellement un fichier `.so`.

## Diagnostic confirmé

### État trouvé avant la correction

| Élément | État trouvé | Conséquence |
| --- | --- | --- |
| Toolchain du dépôt | Aucun `rust-toolchain.toml` | Chaque machine pouvait utiliser une nightly différente |
| Override Rust local | `nightly-2025-01-15` | `rustc` utilisait LLVM 19.1.6 |
| LLVM système | LLVM 22.1.2 | Une compilation locale de `bpf-linker` pouvait sélectionner une autre LLVM |
| `bpf-linker` | Version 0.11.0, génération LLVM 23 | Incompatible avec le bitcode produit par LLVM 19 |
| Build eBPF | Commande séparée et copie conditionnelle d'un `.so` | Le build userspace dépendait d'un ancien artefact externe |

Cette combinaison expliquait pourquoi la compilation fonctionnait auparavant sur une autre machine mais plus sur celle-ci.

### Correction concernant le mode proxy

L'idée générale du mismatch LLVM était correcte, mais la proposition d'utiliser une feature `rust-llvm-19` ne s'applique pas à `bpf-linker 0.11.0`. Le mode proxy a été supprimé dans cette version.

La solution utilisée est donc :

1. sélectionner la nightly attendue par `bpf-linker 0.11.0` ;
2. utiliser le binaire officiel de cette release ;
3. verrouiller cette nightly dans le dépôt.

Références :

- [Release officielle bpf-linker 0.11.0](https://github.com/aya-rs/bpf-linker/releases/tag/v0.11.0)
- [Documentation officielle de bpf-linker](https://github.com/aya-rs/bpf-linker)

## Actions effectuées sur la machine

### 1. Suppression de l'ancien override local

L'override `nightly-2025-01-15`, qui imposait LLVM 19.1.6, a été retiré dans le dossier du projet :

```bash
rustup override unset
```

La sélection de Rust dépend maintenant du fichier `rust-toolchain.toml` versionné dans le dépôt.

### 2. Installation de la nightly compatible

La toolchain suivante a été installée :

```text
nightly-2026-08-12
rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)
LLVM 23.1.0
```

Commande équivalente :

```bash
rustup toolchain install nightly-2026-08-12 \
  --profile minimal \
  --component rust-src \
  --component rustfmt \
  --component clippy
```

### 3. Installation de `bpf-linker`

Le binaire officiel Linux x86_64 de `bpf-linker 0.11.0` a été téléchargé, contrôlé puis installé dans `~/.cargo/bin/bpf-linker`.

SHA-256 de l'archive utilisée :

```text
10f62ba9ab7e544d538370552660efcb4f1a19153d5752bbf0f6b51f3bada450
```

Remarque : le binaire provenant de l'archive officielle v0.11.0 affiche actuellement `bpf-linker 0.0.0` avec `bpf-linker --version`. L'origine et le hash de l'archive ont donc été vérifiés directement.

### 4. Test isolé de la sonde

Avant de modifier le pipeline Cargo, la sonde a été compilée directement avec la nouvelle paire nightly/linker :

```bash
cd execve_probe-ebpf
cargo build --target bpfel-unknown-none
```

Résultat : compilation réussie, sans l'ancienne erreur `memset`.

## Modifications apportées au dépôt

### `rust-toolchain.toml`

Nouveau fichier verrouillant l'environnement Rust :

```toml
[toolchain]
channel = "nightly-2026-08-12"
components = ["rust-src", "rustfmt", "clippy"]
profile = "minimal"
```

Lorsqu'une commande `cargo` ou `rustc` est exécutée dans le projet, `rustup` sélectionne automatiquement cette version.

### `Cargo.toml` à la racine

Changements :

- ajout de `default-members = ["execve_probe", "shared"]` ;
- ajout de `aya-build = 0.2.0` ;
- ajout de `cargo_metadata = 0.23.0`.

Le crate eBPF reste membre du workspace, mais il n'est plus compilé comme un programme Linux userspace par le build racine. Il est compilé spécialement pour `bpfel-unknown-none` par `aya-build`.

### `execve_probe/build.rs`

L'ancien script cherchait ce fichier :

```text
../target/bpfel-unknown-none/debug/libexecve_probe_ebpf.so
```

Il ne le copiait que s'il existait déjà. Le résultat dépendait donc d'une compilation manuelle précédente et pouvait même réutiliser un artefact périmé.

Le nouveau script :

- trouve le package `execve_probe-ebpf` avec les métadonnées Cargo ;
- lance sa compilation avec `aya-build` ;
- impose `nightly-2026-08-12` ;
- construit une release eBPF pour `bpfel-unknown-none` ;
- copie automatiquement l'objet dans `OUT_DIR`.

### `execve_probe-ebpf/Cargo.toml`

La sonde est maintenant déclarée comme un binaire eBPF :

```toml
autolib = false

[[bin]]
name = "execve_probe_ebpf"
path = "src/lib.rs"
```

Cela correspond au fonctionnement attendu par `aya-build`, qui compile les cibles binaires et récupère leurs artefacts.

### `execve_probe-ebpf/src/lib.rs`

Changements :

- récupération directe du nom de commande avec `bpf_get_current_comm()` ;
- suppression de la copie manuelle avec `copy_from_slice`, qui pouvait générer des opérations mémoire problématiques dans le bitcode eBPF ;
- remplacement de `static mut EVENTS` par `static EVENTS`, car `RingBuf` fournit déjà la mutabilité intérieure nécessaire ;
- conservation des champs `timestamp_ns`, `pid`, `uid` et `comm` envoyés au userspace.

### `execve_probe/src/main.rs`

L'objet eBPF est maintenant inclus depuis `OUT_DIR` :

```rust
include_bytes_aligned!(concat!(env!("OUT_DIR"), "/execve_probe_ebpf"))
```

La détection runtime ne cherche plus un fichier dans `target/bpfel-unknown-none/debug`. Ce test était incorrect puisque l'objet est intégré au binaire au moment de la compilation.

La sélection du mode dépend maintenant principalement des privilèges :

- root : tentative de chargement eBPF ;
- utilisateur normal : fallback `/proc`.

### `Cargo.lock`

Le lockfile a été mis à jour pour enregistrer les dépendances nécessaires à `aya-build` et `cargo_metadata`. Cela évite que Cargo choisisse silencieusement d'autres versions sur une nouvelle machine.

### Fichiers README

Le dépôt utilise maintenant l'anglais comme langue principale :

- `README.md` : anglais ;
- `README.fr.md` : français ;
- chaque fichier propose un sélecteur de langue ;
- les instructions utilisent une seule commande de compilation : `cargo build`.

## Validation finale

### Build complet

Commande :

```bash
cargo build
```

Résultat : succès pour le programme userspace et pour la sonde eBPF. L'erreur `memset` n'est plus présente.

### Tests Cargo

Commande :

```bash
cargo test
```

Résultat : succès. Le projet ne contient actuellement aucun test unitaire exécuté, mais toutes les cibles de test se compilent correctement.

### Inspection de l'objet eBPF

L'artefact produit a été inspecté avec `file` et `readelf`.

Résultat principal :

```text
ELF 64-bit LSB relocatable, eBPF
Machine: Linux BPF
```

Les éléments attendus sont présents :

- section `tracepoint` ;
- section `maps` ;
- sections `.BTF` et `.BTF.ext` ;
- symbole `execve_probe` ;
- symbole `EVENTS`.

### Test sans privilèges

Le binaire démarre correctement sans root et sélectionne le mode `/proc` :

```text
eBPF nécessite privilèges root
Mode /proc activé
```

### Test réel avec le noyau

Le test root en conditions réelles a réussi :

- l'objet eBPF a été chargé dans le noyau ;
- le tracepoint `sys_enter_execve` a été attaché ;
- les événements RingBuf sont arrivés dans le userspace ;
- le PID, l'UID et `comm` contenaient des données ;
- 170 événements ont été capturés en 33,6 secondes ;
- Ctrl-C a arrêté le programme proprement ;
- aucune erreur LLVM, `memset`, verifier ou chargement kernel n'est apparue.

La sortie conserve actuellement cette limitation :

```json
{
  "args": [],
  "executable": "unknown"
}
```

La capture du chemin demandé, d'argv et du résultat du syscall est suivie dans
[l'issue #11](https://github.com/MrWolfeez/Uphir/issues/11).

## Installation sur une autre machine

À la racine d'un clone propre :

```bash
# Installer rustup si nécessaire, puis :
cargo install cargo-binstall
cargo binstall bpf-linker@0.11.0

# rustup lit automatiquement rust-toolchain.toml
cargo build

# Exécution eBPF
sudo ./target/debug/execve_probe
```

Vérifications utiles :

```bash
rustup show active-toolchain
rustc --version --verbose
command -v bpf-linker
```

Les valeurs attendues pour Rust sont `nightly-2026-08-12` et `LLVM 23.1.0`.

## Avertissements non bloquants restants

La compilation peut encore afficher :

- des messages `ignoring ... no embedded bitcode` émis par `bpf-linker` pour des métadonnées ou objets intermédiaires ;
- des avertissements userspace concernant une variable `monitor` inutilisée dans le mode dashboard ;
- des champs inutilisés dans `dashboard.rs`.

Ces avertissements ne sont pas responsables de l'ancien échec LLVM et n'empêchent pas la génération d'un objet eBPF valide.

Le formatage global du dépôt n'est pas encore uniforme. Les fichiers touchés par cette correction ont été formatés, mais `cargo fmt --all -- --check` signale encore des différences dans plusieurs fichiers historiques.

## Fichiers historiques non actifs

Les fichiers suivants contiennent encore des chemins ou une ancienne stratégie de build :

- `execve_probe/build.rs.disabled` ;
- `execve_probe/src/main.rs.ebpf_2.2.1` ;
- différents fichiers `*.backup`.

Ils ne sont pas utilisés par Cargo et ont été conservés pour ne pas supprimer les archives du projet. Ils ne reflètent pas le pipeline actif actuel.

## Conclusion

La cause était bien environnementale : l'ancien dépôt ne verrouillait pas la combinaison Rust/LLVM/linker. La correction ne repose plus sur l'état préalable d'une machine ni sur un ancien `.so` présent dans `target`.

Le chemin de build actif est maintenant :

```text
cargo build
    -> execve_probe/build.rs
    -> aya-build
    -> nightly-2026-08-12 / LLVM 23.1
    -> bpf-linker 0.11.0
    -> objet ELF eBPF dans OUT_DIR
    -> objet embarqué dans execve_probe
```

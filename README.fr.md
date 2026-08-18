![Logo Uphir](assets/logofull.png)
![Typographie Uphir](assets/typo.png)

# Sonde EDR Uphir

Surveillance en temps réel de l'exécution des processus Linux avec Rust, Aya,
eBPF et un fallback `/proc`.

[English](README.md) | [Français](README.fr.md)

## État du projet

Uphir est actuellement un prototype fonctionnel, mais pas encore un agent EDR
prêt pour la production.

Le comportement suivant a été validé sous Linux :

- l'objet eBPF est compilé de façon reproductible avec la toolchain verrouillée ;
- le programme est chargé dans le noyau et attaché à `sys_enter_execve` ;
- les événements sont transmis au userspace par une RingBuf ;
- le timestamp, le PID, l'UID et le `comm` de 16 octets sont exportés en JSON ;
- une exécution sans root sélectionne le collecteur `/proc` ;
- un test réel a capturé 170 événements en 33,6 secondes avec un arrêt propre.

Les événements eBPF ne capturent pas encore le chemin demandé de l'exécutable
ni argv. Le JSON contient donc actuellement `"executable": "unknown"` et un
tableau `args` vide. Voir la [feuille de route](#feuille-de-route).

## Prérequis

- Linux avec support eBPF
- `rustup`
- `bpf-linker 0.11.0`

La nightly Rust compatible et les composants requis sont verrouillés dans
[`rust-toolchain.toml`](rust-toolchain.toml).

Installation du binaire officiel de `bpf-linker` avec `cargo-binstall` :

```bash
cargo install cargo-binstall
cargo binstall bpf-linker@0.11.0
```

## Compilation et exécution

Le programme userspace et l'objet eBPF sont compilés ensemble :

```bash
cargo build
```

Exécution avec root pour charger et attacher le programme eBPF :

```bash
sudo ./target/debug/execve_probe
```

Exécution sans root pour utiliser le fallback `/proc` actuel :

```bash
./target/debug/execve_probe
```

Lancement du dashboard dans le terminal :

```bash
sudo ./target/debug/execve_probe --dashboard
```

Le chemin de données `/proc` du dashboard n'est pas encore terminé ; voir
[l'issue #9](https://github.com/MrWolfeez/Uphir/issues/9).

## Exemple de sortie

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
              Noyau Linux
                   │
       Tracepoint sys_enter_execve
                   │
          Programme eBPF Aya
                   │
                RingBuf
                   │
         Userspace Rust/Tokio
            │             │
       Sortie JSON    Dashboard TUI

Fallback sans root : polling /proc → JSON normalisé
```

Le build eBPF est exécuté par `aya-build` depuis `execve_probe/build.rs`.
L'objet ELF est copié dans `OUT_DIR`, puis embarqué dans l'exécutable userspace
pendant la compilation. Le fonctionnement runtime ne dépend donc plus d'un
objet externe dans `target/bpfel-unknown-none`.

## Organisation du dépôt

```text
Uphir/
├── execve_probe/       # Loader, collecteurs, JSON et TUI userspace
├── execve_probe-ebpf/  # Programme eBPF noyau
├── shared/             # Types destinés aux deux côtés
├── docs/               # Rapports techniques et documentation
├── Cargo.toml          # Configuration du workspace
└── rust-toolchain.toml # Nightly Rust verrouillée
```

## Validation du développement

```bash
cargo build
cargo test
```

`cargo test` valide actuellement la compilation, mais n'exécute encore aucun
test unitaire significatif. L'ajout de tests et d'une CI est suivi dans
[l'issue #10](https://github.com/MrWolfeez/Uphir/issues/10).

Le linker peut afficher des avertissements `no embedded bitcode` pour des
objets intermédiaires de métadonnées. Ils n'empêchent pas la génération de
l'objet ELF Linux BPF validé.

## Feuille de route

Fondation terminée :

- [ABI d'événement partagée et versionnée
  (#17)](https://github.com/MrWolfeez/Uphir/issues/17)

Travaux de priorité maximale :

1. [Capturer le filename, les arguments et le résultat d'execve
   (#11)](https://github.com/MrWolfeez/Uphir/issues/11)
2. [Ajouter un chargement eBPF robuste et un fallback `/proc`
   (#12)](https://github.com/MrWolfeez/Uphir/issues/12)
3. [Ajouter des tests automatisés et une CI
   (#10)](https://github.com/MrWolfeez/Uphir/issues/10)

Voir toutes les [issues Uphir ouvertes](https://github.com/MrWolfeez/Uphir/issues).

## Rapport technique

L'analyse complète de l'échec de build, les changements d'environnement et de
code ainsi que les résultats de validation sont consignés dans
[`docs/CORRECTION_BUILD_EBPF.fr.md`](docs/CORRECTION_BUILD_EBPF.fr.md).

Le contrat d'événement versionné entre le noyau et le userspace est documenté
dans [`docs/EVENT_ABI.fr.md`](docs/EVENT_ABI.fr.md).

## Note de sécurité

Ce prototype observe l'exécution des processus et nécessite actuellement root
pour charger son programme eBPF. Examinez le code et l'environnement de
déploiement avant de l'utiliser sur un système sensible. Le déploiement avec
privilèges minimaux est suivi dans
[l'issue #20](https://github.com/MrWolfeez/Uphir/issues/20).

## Licence

À l'exception du code eBPF, Uphir est distribué, au choix, sous les termes de
la [licence MIT](LICENSE-MIT) ou de la
[licence Apache 2.0](LICENSE-APACHE).

Le code eBPF contenu dans `execve_probe-ebpf` est distribué, au choix, sous les
termes de la [GNU General Public License version 2](LICENSE-GPL2) ou de la
[licence MIT](LICENSE-MIT). L'objet eBPF généré déclare `Dual MIT/GPL` au noyau
Linux.

Sauf mention explicite contraire, toute contribution soumise intentionnellement
à Uphir est placée sous les mêmes termes que le composant qu'elle modifie, sans
condition supplémentaire.

# ABI des événements Uphir

[English version](EVENT_ABI.md)

## Résolution de l'issue #17

[L'issue #17](https://github.com/MrWolfeez/Uphir/issues/17) a été terminée par
le commit [`1bba8f6`](https://github.com/MrWolfeez/Uphir/commit/1bba8f6).

Avant la correction, le programme eBPF et le userspace déclaraient chacun une
structure privée `SimpleEvent`. Une troisième structure expérimentale plus
grande, `EdrEvent`, existait dans `shared`, mais n'était pas utilisée par le
chemin RingBuf. Les deux structures actives pouvaient diverger sur l'ordre des
champs, la taille, l'alignement ou le padding tout en produisant des événements
de sécurité apparemment valides mais corrompus.

La résolution :

- remplacement des deux définitions privées de `SimpleEvent` par un unique
  `shared::ExecveEvent` ;
- ajout d'une version d'ABI explicite, de la taille déclarée du payload et de
  flags réservés ;
- fixation du layout de la version 1 à 40 octets avec un alignement de 8 octets ;
- ajout d'assertions de compilation pour la taille, l'alignement et chaque
  offset de champ ;
- ajout d'un parseur userspace strict compatible avec des données RingBuf non
  alignées et rejetant les préfixes ou payloads tronqués, les versions non
  supportées, les tailles invalides, les flags inconnus et les octets en trop ;
- désactivation de la feature `std` par défaut quand `shared` est compilé pour
  eBPF ;
- exposition de `event_abi_version` et `event_size_bytes` dans les métadonnées
  JSON eBPF.

Ce changement établit la fondation nécessaire à l'issue #11. La capture du
chemin, des arguments et du résultat du syscall reste volontairement hors du
périmètre de la version 1.

## ABI v2 : capture enrichie d'execve

La version 2 est maintenant la version émise par la sonde. Elle conserve la
compatibilité de lecture avec la v1 et ajoute :

- le chemin `filename` limité à 255 octets utiles ;
- jusqu'à 16 arguments de 95 octets utiles chacun ;
- les longueurs explicites du chemin et de chaque argument ;
- des flags signalant la troncature ou une erreur de lecture mémoire ;
- le résultat de `sys_exit_execve` (`0` en cas de succès, errno négatif en cas
  d'échec).

La sonde associe `sys_enter_execve` et `sys_exit_execve` par TGID. Un buffer
scratch per-CPU permet de construire le payload de 1 864 octets hors de la pile
eBPF, limitée à 512 octets. Les buffers réutilisés sont effacés avant chaque
capture afin de ne pas exposer des octets résiduels d'un processus précédent.

## Source de vérité

Les payloads RingBuf partagés sont définis dans `shared/src/events.rs` :
`ExecveEventV1` conserve le layout historique et `ExecveEvent` représente la
v2 actuelle. `ParsedExecveEvent` est le résultat versionné du parseur
userspace. Aucun composant ne doit déclarer de copie privée de ces structures.

La version 1 historique possède une taille fixe de 40 octets et un alignement
de 8 octets :

| Offset | Taille | Champ | Signification |
| ---: | ---: | --- | --- |
| 0 | 2 | `abi_version` | Version de l'ABI du payload. |
| 2 | 2 | `event_size` | Taille complète du payload. Doit valoir 40 pour la version 1. |
| 4 | 4 | `flags` | Bits de métadonnées réservés. Doit valoir zéro en version 1. |
| 8 | 8 | `timestamp_ns` | Timestamp monotone produit par `bpf_ktime_get_ns`. |
| 16 | 4 | `pid` | Identifiant du groupe de threads à `sys_enter_execve`. |
| 20 | 4 | `uid` | UID réel à `sys_enter_execve`. |
| 24 | 16 | `comm` | Nom courant de la tâche, complété par des NUL et limité à `TASK_COMM_LEN`. |

La version 2 mesure 1 864 octets avec un alignement de 8 octets :

| Offset | Taille | Champ | Signification |
| ---: | ---: | --- | --- |
| 0 | 2 | `abi_version` | Version 2. |
| 2 | 2 | `event_size` | Taille complète : 1 864 octets. |
| 4 | 4 | `flags` | Troncature du chemin/des arguments ou erreur de lecture. |
| 8 | 8 | `timestamp_ns` | Timestamp monotone à l'entrée du syscall. |
| 16 | 4 | `pid` | TGID du processus. |
| 20 | 4 | `uid` | UID réel. |
| 24 | 8 | `syscall_ret` | Résultat observé à `sys_exit_execve`. |
| 32 | 16 | `comm` | Nom de tâche avant la transition exec. |
| 48 | 2 | `filename_len` | Longueur utile du chemin. |
| 50 | 1 | `args_count` | Nombre d'arguments capturés. |
| 52 | 2 | `args_total_len` | Somme des longueurs d'arguments. |
| 56 | 256 | `filename` | Chemin NUL-terminé et borné. |
| 312 | 16 | `argument_lengths` | Longueur de chacun des 16 slots. |
| 328 | 1 536 | `arguments` | 16 slots de 96 octets. |

`comm` reste volontairement le nom précédent. Le chemin et `argv` décrivent
la nouvelle exécution demandée, tandis que `syscall_ret` indique si elle a
réussi.

## Encodage et compatibilité

Le payload utilise l'ordre natif des octets du noyau et de l'application qui
s'exécutent sur la même machine. Il s'agit d'une ABI en mémoire, pas d'un format
de stockage persistant ni d'un format réseau.

Le userspace accepte un payload complet v1 ou v2 et rejette :

- un préfixe inférieur à quatre octets ;
- une version d'ABI non supportée ;
- une taille déclarée différente de celle de la version annoncée ;
- des bits de flags non supportés par cette version ;
- un payload tronqué ;
- des octets supplémentaires ;
- des longueurs, compteurs ou champs réservés incohérents ;
- un événement v2 émis avant que le résultat du syscall soit connu.

Toute modification incompatible du layout doit incrémenter
`EXECVE_EVENT_ABI_VERSION` et ajouter un parseur explicite pour la nouvelle
version. Il est interdit de réutiliser la version 1 avec d'autres offsets ou
d'autres significations.

## Validation ABI v1

L'implémentation a été validée avec :

```bash
cargo test --workspace
cargo clippy -p shared --no-default-features --features ebpf -- -D warnings
cargo build
```

Résultats observés :

- les 8 tests de l'ABI ont réussi ;
- le contrôle Clippy strict en `no_std` a réussi ;
- les builds userspace et eBPF ont réussi ;
- l'objet généré était un ELF `EM_BPF` contenant le programme tracepoint, la
  map RingBuf `EVENTS`, les sections BTF et la licence `Dual MIT/GPL` ;
- un smoke test noyau exécuté en root a attaché `sys_enter_execve` et capturé
  86 événements en 13,4 secondes ;
- les événements JSON reçus indiquaient `event_abi_version: 1` et
  `event_size_bytes: 40` ;
- l'arrêt avec `Ctrl-C` était propre et aucun payload RingBuf n'a été rejeté.

## Validation ABI v2

Contrôles automatisés réussis :

```bash
cargo test --workspace
cargo clippy -p shared --no-default-features --features ebpf -- -D warnings
cd execve_probe-ebpf
cargo clippy --release --target bpfel-unknown-none -- -D warnings
cargo build --release --target bpfel-unknown-none
```

- 14 tests ABI et 2 tests de génération JSON réussissent ;
- les contrôles Clippy stricts userspace et eBPF réussissent ;
- le build racine réussit ;
- l'ELF contient `execve_probe`, `execve_exit`, `EVENTS`, `SCRATCH` et
  `PENDING_EXECVE` ainsi que les sections BTF.

Le smoke test noyau en root a également réussi :

- le verifier a accepté les deux programmes ;
- `sys_enter_execve` et `sys_exit_execve` ont été attachés ;
- 101 événements ABI v2 ont été reçus en 8,6 secondes ;
- les chemins et arguments complets observés étaient cohérents ;
- les succès remontaient `syscall_result: 0` ;
- les recherches `PATH` échouées remontaient `syscall_result: -2` et
  `errno: 2` ;
- les événements examinés avaient `capture_flags: 0`, sans erreur de lecture
  ni troncature ;
- l'arrêt avec `Ctrl-C` était propre.

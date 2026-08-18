# ABI des événements Uphir

[English version](EVENT_ABI.md)

## Source de vérité

Le payload RingBuf partagé entre le programme eBPF et l'application userspace
est `shared::ExecveEvent`, défini dans `shared/src/events.rs`. Aucun des deux
côtés ne doit déclarer une copie privée de cette structure.

La version 1 de l'ABI possède une taille fixe de 40 octets et un alignement de
8 octets. Le layout est vérifié à la compilation et couvert par les tests
userspace.

| Offset | Taille | Champ | Signification |
| ---: | ---: | --- | --- |
| 0 | 2 | `abi_version` | Version de l'ABI du payload. La version 1 est actuellement supportée. |
| 2 | 2 | `event_size` | Taille complète du payload. Doit valoir 40 pour la version 1. |
| 4 | 4 | `flags` | Bits de métadonnées réservés. Doit valoir zéro en version 1. |
| 8 | 8 | `timestamp_ns` | Timestamp monotone produit par `bpf_ktime_get_ns`. |
| 16 | 4 | `pid` | Identifiant du groupe de threads à `sys_enter_execve`. |
| 20 | 4 | `uid` | UID réel à `sys_enter_execve`. |
| 24 | 16 | `comm` | Nom courant de la tâche, complété par des NUL et limité à `TASK_COMM_LEN`. |

`comm` peut encore décrire le processus avant son remplacement par le nouvel
exécutable. La capture du chemin et des arguments est suivie dans l'issue #11.

## Encodage et compatibilité

Le payload utilise l'ordre natif des octets du noyau et de l'application qui
s'exécutent sur la même machine. Il s'agit d'une ABI en mémoire, pas d'un format
de stockage persistant ni d'un format réseau.

Le userspace accepte uniquement un payload version 1 complet. Il rejette :

- un préfixe inférieur à quatre octets ;
- une version d'ABI non supportée ;
- une taille déclarée différente de 40 octets ;
- des bits de flags non supportés ;
- un payload tronqué ;
- des octets supplémentaires.

Toute modification incompatible du layout doit incrémenter
`EXECVE_EVENT_ABI_VERSION` et ajouter un parseur explicite pour la nouvelle
version. Il est interdit de réutiliser la version 1 avec d'autres offsets ou
d'autres significations.

## Validation

Exécuter :

```bash
cargo test -p shared
cargo build
```

Les tests vérifient la taille, l'alignement, chaque offset, le parsing depuis
une adresse non alignée et tous les cas de rejet. Le build complet compile le
même type pour la cible `bpfel-unknown-none` avec `std` désactivé.

# Cahier des charges — cockpit de développement Uphir

**Statut :** proposition de cadrage. Le nom « Uphir Studio » est provisoire.
Ce document décrit une application compagnon ; il ne décrit pas une fonction
de la sonde EDR.

## 1. Objectif

Donner au mainteneur une vue compréhensible et vérifiable du projet : ce qui
existe, ce qui fonctionne, ce qui reste à faire, pourquoi une tâche est
prioritaire et comment la réaliser. Le cockpit doit aussi aider à apprendre
les composants Rust/eBPF au fil des changements.

Il sert d'interface de lecture et d'explication pour le développement. Il ne
remplace ni le dépôt Git, ni les issues et pull requests GitHub, ni les
documents d'architecture.

## 2. Séparation avec Uphir EDR

| Uphir EDR | Cockpit de développement |
| --- | --- |
| Sonde Linux eBPF et collecteur `/proc` | Application compagnon pour suivre et comprendre le projet |
| Observe les événements de processus sur une machine surveillée | Présente l'architecture, la feuille de route, les versions, les PR, la CI et les décisions |
| Peut nécessiter des privilèges système pour charger eBPF | Fonctionne sans privilèges root et sans accès au runtime de la sonde |

Le cockpit aura son propre dépôt et son propre cycle de publication si le
prototype est retenu. Aucun code de cette application ne devra être embarqué
dans l'agent EDR.

## 3. Utilisateur et besoins principaux

La première version cible une personne qui maintient seule le projet. Elle
doit pouvoir répondre rapidement à ces questions :

- Quelle version est publiée et quelle version est en cours de développement ?
- Quel est l'état du projet et quelle est la prochaine tâche ?
- Pourquoi cette tâche passe-t-elle avant les autres ?
- Quels composants, fichiers, tests, issues et PR sont concernés ?
- La CI ou l'audit de dépendances signale-t-il un problème ?
- Quelles décisions ont déjà été prises et sur quelles preuves ?
- Que dois-je apprendre pour traiter cette tâche et comment vérifier le résultat ?

## 4. Périmètre du MVP

### 4.1 Vue d'ensemble

Afficher la version/tag courant, la branche suivie, l'avancement des priorités,
les issues et PR ouvertes, l'état des contrôles CI et les alertes de dépendances
ou de sécurité disponibles. Chaque état doit renvoyer vers sa source GitHub et
indiquer la date de dernière synchronisation. Les données périmées ou
indisponibles doivent être visibles.

### 4.2 Carte de l'architecture

Présenter les principaux composants et le chemin d'un événement : programmes
eBPF, ABI partagée, RingBuf, collecteur userspace, fallback `/proc`, sortie JSON
et dashboard. Chaque élément renvoie vers les fichiers ou documents qui le
décrivent. La carte distingue les fonctions validées des fonctions planifiées.

### 4.3 Fiche de tâche et parcours d'apprentissage

Pour une issue ou une tâche, présenter son objectif, sa priorité et sa
justification, ses dépendances, les fichiers concernés, les notions à
comprendre, les commandes de validation et le résultat attendu. Le contenu
technique doit avoir des liens vers le code, la documentation, les tests et la
PR associée.

### 4.4 Versions et changements

Rassembler les tags/releases, les changements fusionnés et les liens vers les
commits et PR correspondants. GitHub reste la source de vérité pour les
versions et le code ; le cockpit en fournit une lecture synthétique.

### 4.5 Journal de décisions

Chaque décision importante peut être enregistrée comme une fiche courte :
question, contexte, options examinées, critères, décision humaine, justification,
preuves et liens vers les issues/PR. Une décision peut être révisée et doit
indiquer son statut.

Si une assistance IA est utilisée, la fiche peut noter le fournisseur et le
modèle indiqués, la date, l'objectif, un résumé de la proposition, les sources
et la décision humaine. Le journal conserve les conclusions utiles et
vérifiables, pas des transcriptions brutes de raisonnements internes. Les
secrets et données personnelles ne doivent jamais y être copiés.

## 5. Hors périmètre du MVP

- L'observation, la détection ou la réponse aux événements sur les machines :
  ces fonctions appartiennent à Uphir EDR.
- La création, la modification ou la fusion d'issues et de PR : le cockpit
  renvoie vers GitHub en lecture seule.
- L'exécution de commandes depuis une interface hébergée.
- Les décisions automatiques de priorité, de classification ou de fusion.
- Le stockage de secrets, de journaux sensibles ou de transcriptions complètes
  de conversations IA.

## 6. Terminal et commandes

Le MVP n'embarque pas de terminal interactif et ne lance aucune commande. Il
peut afficher des recettes copiables, avec leur répertoire de travail, leur
raison d'être et le résultat attendu.

Un éventuel exécuteur local fera l'objet d'une décision et d'une revue de
sécurité séparées. Il devra montrer la commande exacte et son répertoire,
demander une confirmation à chaque exécution, ne pas accepter de shell arbitraire
et ne pas lancer de commande privilégiée. L'application web ne doit jamais
pouvoir exécuter des commandes sur l'hôte.

## 7. Sécurité et architecture proposée

- Démarrer en local et pour un seul mainteneur ; aucun déploiement public dans
  le MVP.
- Utiliser des accès GitHub en lecture seule, limités aux informations
  nécessaires. Les identifiants restent côté serveur ou dans le mécanisme de
  secrets local retenu ; ils ne sont jamais intégrés au navigateur, au dépôt ou
  aux journaux.
- Ne pas donner au cockpit d'accès au noyau, aux événements temps réel ni aux
  privilèges root de la sonde.
- Ne pas dupliquer le backlog : chaque issue, PR, check et alerte affiche un
  lien vers sa source et un horodatage de synchronisation.
- Afficher les erreurs de synchronisation et ne pas présenter une ancienne
  donnée comme un état courant.
- Considérer tout texte issu d'une issue, d'une PR ou d'un fichier du dépôt
  comme du contenu à afficher, pas comme une instruction à exécuter.

Architecture logique envisagée :

```text
Documentation du dépôt ─┐
Issues, PR, CI, versions ├─> Agrégateur en lecture seule ─> Interface web locale
Alertes GitHub ─────────┘

Pas de chemin de commande entre le cockpit et Uphir EDR ou le noyau.
```

Le choix du framework et de l'hébergement est reporté jusqu'à la validation du
prototype. La première cible reste une application locale, indépendante du
runtime EDR.

## 8. Étapes de réalisation proposées

1. **Cadrage visuel :** valider les écrans et les réponses aux questions de la
   section 3 avec des données d'exemple.
2. **Prototype en lecture seule :** vue d'ensemble, carte d'architecture,
   priorités et liens GitHub ; vérifier la fraîcheur des données.
3. **Espace de connaissance :** fiches de tâches, journal de décisions et
   parcours d'apprentissage liés aux fichiers et aux PR.
4. **Revue de sécurité et d'usage :** confirmer permissions, traitement des
   alertes et besoin réel d'un exécuteur local avant tout ajout d'écriture ou
   de terminal.

Chaque étape doit rester utilisable sans intégrer de fonctions du cockpit dans
la sonde Uphir.

## 9. Critères d'acceptation du MVP

- Depuis la vue d'ensemble, le mainteneur peut trouver la version suivie, la
  prochaine priorité et une justification reliée aux issues.
- Les PR, contrôles CI et alertes visibles ouvrent leur source GitHub.
- Les états affichent une date de synchronisation et signalent les données
  périmées ou les erreurs de lecture.
- La carte relie les composants à la documentation et aux fichiers actifs.
- Une fiche de tâche donne les validations à lancer et explique les résultats
  attendus.
- Le journal de décisions lie toute décision importante à des preuves et à
  une validation humaine.
- Le MVP ne peut ni modifier GitHub, ni exécuter une commande, ni charger un
  programme eBPF.

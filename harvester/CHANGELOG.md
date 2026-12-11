# Historique des versions du Seahawks Harvester

Numérotation `MAJEUR.MINEUR.CORRECTIF` (versionnement sémantique), sans suffixe :
le schéma du contrat d'échange n'accepte que `X.Y.Z` dans `probe.version`.

- **CORRECTIF** : correction d'un défaut, sans nouvelle fonction.
- **MINEUR** : nouvelle fonction, sans rien casser.
- **MAJEUR** : changement incompatible (par exemple un nouveau format de rapport).
- Tant que la version commence par `0.`, le Harvester est en développement ;
  `1.0.0` est réservée à la version livrée pour la soutenance, après la recette (T-09).

Le fichier `VERSION` contient le numéro et la date de la version, en UTC :
`X.Y.Z AAAA-MM-JJTHH:MMZ`. Chaque version publiée porte l'étiquette Git
`harvester-vX.Y.Z` sur la branche `main`.

À ne pas confondre :

| Numéro | Désigne |
|---|---|
| `probe.version` (ce fichier) | le logiciel Harvester |
| `schema_version` (`"1.0"`) | le format du rapport |
| version du contrat (v1.1) | le document des règles d'échange |

---

## 0.6.0 — 11/12/2026

Installation reproductible (H-15) et tests (H-16).

- `install/install-harvester.sh` : installe une sonde complète sur une Debian 13 neuve, ou met à
  jour une sonde existante (`--branch`). Idempotent. Compte `seahawks` sans fichiers par défaut,
  arborescence et droits, code par `git`, environnement Python, `.env` créé s'il manque (jamais
  écrasé), commandes des techniciens, règle sudo vérifiée par `visudo`, service et minuteur
  systemd (intervalle repris du `.env`), ping non privilégié, LLMNR désactivé. Le minuteur ne
  démarre que si la configuration est valide. Le token n'est jamais demandé en argument.
- `tests/` (H-16) : 71 tests unitaires sans réseau, lancés par GitHub Actions.

## 0.5.0 — 11/12/2026

Planification des collectes et rétention (H-14).

- Service `seahawks-harvester.service` (une collecte, puis arrêt) et minuteur
  `seahawks-harvester.timer` : première collecte 2 min après le démarrage, puis toutes les
  15 min (contrat, section 7). Pas de collectes simultanées.
- Service durci : compte seahawks, aucune capacité, `NoNewPrivileges`, système en lecture seule
  sauf `reports/`, `logs/`, `data/` et `www/`, `/tmp` privé.
- Commande `seahawks-collect` : collecte à la demande pour le groupe `seahawks-view`, autorisée
  par une règle sudo limitée au seul démarrage du service, puis verdict de `seahawks-status`.
- `retention.py` : purge de l'historique, de `rejected/` et des lignes de la base plus anciens que
  `SEAHAWKS_RETENTION_DAYS` (facultatif, 30 jours par défaut, 1 à 365). Un rapport pas encore
  livré au centre n'est jamais supprimé. Erreur journalisée (`retention_error`) sans arrêter la
  collecte.

## 0.4.0 — 10/12/2026

Tableau de bord local (H-10).

- `dashboard.py` génère à chaque collecte `/opt/seahawks/www/index.html` (page autonome en
  français, rafraîchie toutes les 60 s) et `status.json`, à partir de la base SQLite
  (repli sur `latest.json`).
- Page : les 5 indicateurs du sujet en tête, envoi au centre, hôtes et ports avec zone de
  recherche, 10 dernières collectes, latence moyenne sur 24 h, `report_id` et SHA-256.
  Alerte « données anciennes » au-delà de 2 × l'intervalle de collecte.
- Sécurité : tout est échappé (`html.escape`), politique CSP stricte (empreintes du style et
  du script intégrés), aucune ressource externe, aucun secret dans `www/`.
- Commandes pour les techniciens (groupe `seahawks-view`, lecture seule de `www/`) :
  `seahawks-status` (verdict et codes de sortie 0/1/2) et `seahawks-dashboard` (serveur
  temporaire lié à 127.0.0.1, consulté par tunnel SSH).
- Une erreur de génération est journalisée (`dashboard_error`) sans arrêter la collecte.

## 0.3.0 — 10/12/2026

Base de données SQLite locale (H-17), demandée par l'encadrant.

- H-17 : chaque collecte conforme est enregistrée dans `/opt/seahawks/data/harvester.sqlite3`
  (tables `collections`, `hosts`, `open_ports`), **en plus** des fichiers JSON, qui restent
  le format d'échange du contrat. Contrat inchangé.
- L'état d'envoi au Nester (`en_attente`, `envoye`, `doublon`, `refuse`) est mis à jour par
  `sender.py`.
- Requêtes paramétrées, une transaction par collecte, tables STRICT, clés étrangères et
  contraintes CHECK reprises du schéma du contrat ; base en 640 dans un dossier 750.
- Import de l'historique existant à la création, puis rattrapage automatique des rapports
  manquants (après une panne de la base).
- Une erreur de la base est journalisée (`database_error`) sans arrêter la collecte ni l'envoi.
- Consultation en lecture seule : `python database.py` affiche le résumé de la base.

## 0.2.0 — 08/12/2026

Première version fonctionnelle de bout en bout : collecte, rapport, envoi, journaux.

- H-03 : configuration lue dans `.env` (mode 600 exigé), paramètres vérifiés.
- H-04 : découverte des hôtes sans privilèges (nmap `--unprivileged`, sondes TCP).
- H-05 : ports TCP ouverts (`-sT --top-ports 100`).
- H-06 : latence WAN par pings ICMP non privilégiés (icmplib).
- H-07 : rapport JSON conforme au contrat, validé par le schéma, écritures atomiques en 640.
- H-11 : envoi au Nester en HTTPS vérifié, file `outbox/`, mode déconnecté (contrat v1.1).
- H-09 : journaux structurés JSON avec rotation, secrets jamais journalisés.
- H-08 : règle de version, date en UTC, `CHANGELOG.md`, version dans le journal.

## 0.1.0 — 03/12/2026

Arborescence du dépôt (H-02) : dossiers, `VERSION`, `.gitignore`. Aucun code.

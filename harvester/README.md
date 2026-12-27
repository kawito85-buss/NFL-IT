# Seahawks Harvester

Sonde de supervision installée dans chaque franchise. Toutes les 15 minutes, elle découvre les
équipements du réseau local, mesure la latence vers Internet, écrit un rapport JSON et l'envoie
au centre **Seahawks Nester**. Si le centre ne répond pas, la sonde garde ses rapports et reste
consultable sur place.

- **Version :** voir [`VERSION`](VERSION) et [`CHANGELOG.md`](CHANGELOG.md)
- **Système :** Debian 13, Python 3.13, nmap
- **Droits :** compte de service `seahawks`, jamais root

## Fonctions

| Fonction | Fichier |
|---|---|
| Configuration lue dans `.env` et vérifiée | `src/config.py` |
| Découverte des hôtes et des 100 ports TCP principaux, sans privilèges | `src/discovery.py` |
| Latence WAN : moyenne, minimum, maximum, perte | `src/latency.py` |
| Rapport JSON horodaté en UTC, avec empreinte SHA-256 | `src/report.py` |
| Envoi HTTPS au Nester et file d'attente `outbox/` | `src/sender.py` |
| Base SQLite locale : mesures, hôtes, ports, état d'envoi | `src/database.py` |
| Tableau de bord local | `src/dashboard.py` |
| Journal JSON avec rotation | `src/log.py` |
| Purge de l'historique (30 jours par défaut) | `src/retention.py` |

## Installation et mise à jour

Un seul script installe la sonde sur une Debian 13 neuve, ou la met à jour. Il peut être relancé
sans risque. Étapes, options et codes de sortie : [`install/README.md`](install/README.md).

```bash
curl -fsSLO https://raw.githubusercontent.com/kawito85-buss/NFL-IT/main/harvester/install/install-harvester.sh
less install-harvester.sh              # lire le script avant de l'exécuter
sudo bash install-harvester.sh         # code 3 : .env à compléter
sudo -u seahawks nano /opt/seahawks/config/.env
sudo bash install-harvester.sh         # code 0 : minuteur démarré
```

## Configuration

Le fichier `/opt/seahawks/config/.env` (droits 600) est créé à partir de
[`config/.env.example`](config/.env.example), où chaque paramètre est commenté. À renseigner :

| Paramètre | Rôle |
|---|---|
| `SEAHAWKS_PROBE_ID` | identifiant de la sonde, déclaré aussi au Nester |
| `SEAHAWKS_SCAN_NETWORK` | réseau **autorisé** à scanner (256 adresses au maximum) |
| `SEAHAWKS_NESTER_URL` | point de dépôt du Nester, en HTTPS |
| `SEAHAWKS_NESTER_TOKEN` | token de la sonde |
| `SEAHAWKS_CA_BUNDLE` | certificat de l'autorité du Nester, si elle est privée |

Ne jamais versionner le vrai `.env` : il contient le token.

## Utilisation

Commandes pour les techniciens du groupe `seahawks-view` :

| Commande | Rôle |
|---|---|
| `seahawks-status` | état de la sonde et action à mener (code 0 OK, 1 attention, 2 indisponible) |
| `seahawks-collect` | lance une collecte tout de suite, puis affiche l'état |
| `seahawks-dashboard` | ouvre le tableau de bord sur `127.0.0.1:8080`, à consulter par tunnel SSH |

## Mode déconnecté

Si le Nester est injoignable, ou s'il refuse le token, les rapports restent dans
`reports/outbox/`. Ils repartent à la collecte suivante, du plus ancien au plus récent.
Un rapport pas encore livré n'est jamais purgé.

## Sécurité

- Aucun droit root et aucune capacité particulière donnée à nmap.
- Service systemd durci : système en lecture seule, sauf les dossiers de travail.
- Certificat du Nester toujours vérifié, redirections jamais suivies.
- Token absent des journaux, du tableau de bord et des arguments de commande.

## Tests

Les 71 tests n'utilisent ni le réseau ni les droits root. Depuis la racine du dépôt :

```bash
python -m pip install -r harvester/requirements.txt
python -m unittest discover -s harvester/tests -v
```

GitHub Actions les lance à chaque modification de la sonde ou du contrat. Les vérifications à
faire sur la VM sont dans [`docs/recette-harvester.md`](../docs/recette-harvester.md).

## Organisation

```text
harvester/
├── bin/        commandes des techniciens
├── config/     modèle de configuration
├── install/    script d'installation
├── src/        code de la sonde
├── systemd/    service, minuteur et règle sudo
└── tests/      tests unitaires
```

Le format des rapports et les règles d'envoi sont définis dans le
[contrat d'échange](../contrat/CONTRAT_ECHANGE.md).

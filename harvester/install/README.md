# Installation de la sonde Seahawks Harvester (H-15)

Un seul script installe une sonde complète sur une **Debian 13 neuve**, ou met à jour
une sonde existante. Il peut être relancé autant de fois que nécessaire (idempotent).

## Première installation

```bash
curl -fsSLO https://raw.githubusercontent.com/kawito85-buss/NFL-IT/main/harvester/install/install-harvester.sh
less install-harvester.sh                 # le lire avant de l'exécuter (jamais « curl | bash »)
sudo bash install-harvester.sh            # code 3 : installation faite, .env à compléter
sudo nano /opt/seahawks/config/.env       # identifiant de sonde, réseau, URL et token du Nester
sudo bash install-harvester.sh            # code 0 : configuration valide, minuteur démarré
sudo usermod -aG seahawks-view <technicien>   # accès en lecture aux résultats
```

## Mise à jour

```bash
sudo bash install-harvester.sh --branch main
```

Le code est mis à jour par `git` (avance rapide uniquement : une modification locale
arrête le script au lieu d'être écrasée). Le `.env` n'est jamais écrasé.

## Ce que fait le script

| Étape | Contenu |
|---|---|
| 1 | Vérifications : root, Debian 13 |
| 2 | Paquets : `nmap python3 python3-venv git sudo ca-certificates` |
| 3 | Compte système `seahawks` (nologin, sans fichiers par défaut) et groupe `seahawks-view` |
| 4 | `/opt/seahawks` 710, `app config data logs reports` 750, `www` 2750 |
| 5 | Code : `git clone` (ou mise à jour) sous le compte `seahawks` |
| 6 | Environnement Python (`app/.venv`), versions exactes de `requirements.txt` |
| 7 | `.env` créé depuis `.env.example` s'il n'existe pas (600) |
| 8 | `seahawks-status`, `seahawks-dashboard`, `seahawks-collect` dans `/usr/local/bin` |
| 9 | Règle sudo `/etc/sudoers.d/seahawks-collect`, vérifiée par `visudo` |
| 10 | Service et minuteur systemd ; intervalle repris de `SEAHAWKS_INTERVAL_MINUTES` |
| 11 | Ping non privilégié autorisé pour `seahawks` si besoin ; LLMNR désactivé |
| 12 | Validation du `.env` ; minuteur démarré seulement si la configuration est complète |

## Options et codes de sortie

| Option | Rôle |
|---|---|
| `--branch NOM` | branche ou version à installer (défaut : `main`) |
| `--repo URL` | dépôt Git (défaut : GitHub du projet) |
| `--skip-packages` | ne pas utiliser `apt` (paquets déjà installés) |

Codes : `0` installé et démarré ; `3` installé, `.env` à compléter ; `1` erreur (étape indiquée).

Le token du Nester n'est jamais demandé ni passé en argument : il ne doit apparaître
ni dans l'historique du shell, ni dans la liste des processus.

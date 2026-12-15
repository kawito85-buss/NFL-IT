# Fiche de recette — Seahawks Harvester (sonde)

Vérifications à rejouer **sur la VM de la sonde** après une installation, une mise à jour,
ou juste avant la soutenance. Chaque ligne donne la commande, le résultat attendu, et le
module qu'elle valide. Une ligne qui échoue indique le module à examiner.

- Compte d'administration : `agiannetto` (sudo). Compte de test technicien : `technicien`
  (groupe `seahawks-view`, sans mot de passe, utilisé uniquement avec `sudo -u`).
- Ne lancer la sonde que sur le réseau autorisé du lab (`172.16.160.0/24`).
- Version de référence : **0.6.0** (H-15).

## 0. Tests automatiques (sur un poste de développement ou dans GitHub Actions)

| # | Commande (racine du dépôt) | Attendu |
|---|---|---|
| 0.1 | `python -m unittest discover -s harvester/tests -v` | `OK` (71 tests), sans réseau ni droits root |
| 0.2 | Onglet « Checks » de la pull request | ✅ « Tests Harvester » |

## 1. Installation et droits (H-15, H-01, H-02, H-13, H-10, H-17)

| # | Commande | Attendu |
|---|---|---|
| 1.0 | `sudo bash install-harvester.sh --branch <branche>` (deux fois de suite) | `[12/12]` puis « Installation terminée », code `0` les deux fois (code `3` tant que le `.env` est incomplet) |
| 1.1 | `id seahawks` | compte système (uid < 1000), groupe `seahawks` |
| 1.2 | `getent passwd seahawks` | shell `/usr/sbin/nologin` |
| 1.3 | `sudo ls -la /opt/seahawks` | `drwx--x---` groupe `seahawks-view` ; `app config data logs reports` en `drwxr-x--- seahawks seahawks` ; `www` en `drwxr-s--- seahawks seahawks-view` |
| 1.4 | `sudo stat -c '%a %U' /opt/seahawks/config/.env` | `600 seahawks` |
| 1.5 | `getcap $(command -v nmap)` | aucune ligne (pas de setcap, décision H-13) |
| 1.6 | `sudo -u technicien cat /opt/seahawks/config/.env` | `Permission denied` |
| 1.7 | `sudo -u technicien cat /opt/seahawks/.bashrc` | `Permission denied` |

## 2. Configuration et version (H-03, H-08)

| # | Commande | Attendu |
|---|---|---|
| 2.1 | `sudo -u seahawks -H /opt/seahawks/app/.venv/bin/python /opt/seahawks/app/NFL-IT/harvester/src/config.py` | « Configuration valide », token absent de l'affichage |
| 2.2 | `cat /opt/seahawks/app/NFL-IT/harvester/VERSION` | `0.6.0 2026-12-11T18:30Z` (numéro X.Y.Z + date UTC) |

## 3. Collecte complète (H-04 à H-07, H-09, H-11, H-17, H-10)

| # | Commande | Attendu |
|---|---|---|
| 3.1 | `sudo systemctl start seahawks-harvester.service` | retour au prompt après ~1 min, sans message |
| 3.2 | `systemctl status seahawks-harvester.service --no-pager` | `inactive (dead)` et `Finished` (normal : une collecte, puis arrêt) |
| 3.3 | `sudo tail -n 12 /opt/seahawks/logs/harvester.log` | lignes JSON : `collection_started` … `scan_finished` … `latency_measured` … `report_written` … `dashboard_written` … `collection_finished` |
| 3.4 | `sudo grep -c Bearer /opt/seahawks/logs/harvester.log` | `0` : l'en-tête d'authentification n'est jamais journalisé ; le masquage du token est vérifié par les tests 0.1 (H-09, H-11) |
| 3.5 | `sudo -u seahawks -H /opt/seahawks/app/.venv/bin/python /opt/seahawks/app/NFL-IT/harvester/src/database.py` | résumé JSON : `collections`, `hosts`, `open_ports` > 0 ; dernière collecte à la bonne heure |
| 3.6 | `sudo ls -l /opt/seahawks/www` | `index.html` et `status.json` en `-rw-r----- seahawks seahawks-view` |

## 4. Consultation par le technicien (H-10)

| # | Commande | Attendu |
|---|---|---|
| 4.1 | `sudo -u technicien seahawks-status; echo $?` | les 5 indicateurs en français ; `0` (OK) si le Nester a tout reçu, `1` (ATTENTION) avec la raison sinon |
| 4.2 | `sudo -u technicien seahawks-dashboard` puis, sur le PC : `ssh -L 8080:127.0.0.1:8080 <compte>@<IP de la sonde>` et http://localhost:8080 | page « Seahawks Harvester — tableau de bord local » ; `Ctrl+C` pour arrêter |
| 4.3 | Dans la page : taper `22` dans la recherche | seuls les hôtes avec le port 22 ouvert restent affichés |

## 5. Planification et collecte à la demande (H-14)

| # | Commande | Attendu |
|---|---|---|
| 5.1 | `systemctl list-timers seahawks-harvester.timer --no-pager` | prochaine exécution dans 15 min au plus |
| 5.2 | `systemctl is-enabled seahawks-harvester.timer` | `enabled` (relancé au démarrage) |
| 5.3 | `sudo -u technicien seahawks-collect; echo $?` | « Collecte terminée », puis le verdict de `seahawks-status` |
| 5.4 | `sudo -l -U technicien` | une seule règle : `systemctl start seahawks-harvester.service` |
| 5.5 | `sudo -u technicien sudo -n /usr/bin/systemctl stop seahawks-harvester.timer` | refusé (`a password is required`) |
| 5.6 | `sudo systemd-analyze security seahawks-harvester.service --no-pager \| tail -1` | score ≈ 3.1 « OK » |
| 5.7 | Redémarrer la VM, attendre 3 min, puis `sudo tail -n 3 /opt/seahawks/logs/harvester.log` | une collecte a eu lieu ~2 min après le démarrage |

## 6. Mode déconnecté et envoi (H-11)

| # | Situation | Attendu |
|---|---|---|
| 6.1 | Nester arrêté ou injoignable, puis une collecte | collecte `ok`, rapport ajouté dans `outbox/`, `seahawks-status` signale les rapports en attente |
| 6.2 | Nester de nouveau joignable, collecte suivante | `outbox/` se vide du plus ancien au plus récent ; états `envoye` dans la base |
| 6.3 | Token volontairement faux dans le `.env` | `send_stopped` en ERROR (401), **toute la file reste dans `outbox/`**, code de sortie 5 |

## 7. Rétention (H-14)

| # | Commande | Attendu |
|---|---|---|
| 7.1 | `sudo grep RETENTION /opt/seahawks/config/.env` | absent (30 jours par défaut) ou valeur entre 1 et 365 |
| 7.2 | Après 30 jours de fonctionnement : `sudo grep retention_done /opt/seahawks/logs/harvester.log \| tail -1` | nombre de fichiers et de lignes supprimés ; `outbox/` jamais touchée |

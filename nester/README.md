# API Nester

L'endpoint `POST /api/v1/reports` reçoit les rapports JSON du Harvester.
Il valide le token, la taille (1 000 000 octets), le schéma v1.0, l'identité
de la sonde et l'empreinte `X-Report-SHA256`. Les rapports acceptés sont écrits
dans `storage/reports/`; SQLite conserve les identifiants déjà reçus et le
dernier contact de chaque sonde.

## État des sondes

Le service `nester.src.services.probe_status.get_probe_status` calcule l'état à
partir du dernier contact enregistré : une sonde est `connected` si ce contact
remonte à au plus deux intervalles de collecte, sinon elle est `disconnected`.
L'intervalle par défaut est de 30 minutes. Le calcul est effectué à la demande,
sans stocker un état susceptible de devenir obsolète entre deux collectes.
`GET /api/v1/probes` fournit l'inventaire des sondes configurées, leur état,
leur dernière version, leur adresse, leur dernier contact et le résultat du
dernier scan. Les nouvelles informations sont ajoutées à la base SQLite en
conservant les anciennes installations.

## Configuration et lancement local

`NESTER_TOKEN_HASHES` est un objet JSON associant chaque `probe_id` à l'empreinte
SHA-256 hexadécimale de son token. Le token lui-même n'est ni stocké ni journalisé.
Pour calculer une empreinte sans afficher le token saisi :

```powershell
python -c "import getpass,hashlib; print(hashlib.sha256(getpass.getpass('Token: ').encode()).hexdigest())"
```

Configurer ensuite la variable d'environnement avec les empreintes des sondes :

```powershell
$env:NESTER_TOKEN_HASHES = '{"harvester-sea-01":"<empreinte-sha256>"}'
python -m nester.run
```

Le serveur Flask local écoute sur `127.0.0.1:5000`. En déploiement, Nginx doit
terminer TLS et transmettre les requêtes à Flask ; ne pas exposer le serveur de
développement directement sur le réseau.

## Journalisation JSON

Les événements applicatifs du Nester sont écrits dans
`nester/logs/nester.log`, avec rotation à 1 Mo sur 5 anciens fichiers.
Chaque ligne contient au minimum `time`, `level`, `event`, `message`,
`probe_id` et/ou `report_id` lorsque ces données sont disponibles.
Les tokens ne sont jamais journalisés.

## Reverse proxy HTTPS

La configuration prête pour le lab est
`nester/config/nginx-seahawks.conf`. Elle écoute sur 443, vérifie les fichiers
TLS `/etc/seahawks/certs/nester.crt` et `.key`, limite les rapports à 1 Mo et
transmet les requêtes vers Gunicorn sur `127.0.0.1:5000`.

Installation Linux indicative :

```bash
pip install -r nester/requirements.txt
sudo cp nester/config/nginx-seahawks.conf /etc/nginx/sites-available/nester
sudo ln -s /etc/nginx/sites-available/nester /etc/nginx/sites-enabled/nester
sudo nginx -t
sudo systemctl reload nginx
```

Le service systemd exemple est `nester/config/nester.service`. Adaptez les
chemins, l'utilisateur système et les empreintes des tokens avant installation.

### Compte de service non-root

Créer un compte dédié, sans shell interactif et sans appartenir à `sudo` :

```bash
sudo useradd --system --home /opt/seahawks --shell /usr/sbin/nologin nester
sudo mkdir -p /opt/seahawks/config
sudo install -d -o nester -g nester -m 0750 /opt/seahawks/NFL-IT/nester/storage
sudo install -d -o nester -g nester -m 0750 /opt/seahawks/NFL-IT/nester/logs
sudo install -o root -g nester -m 0640 nester/config/nester.env.example /opt/seahawks/config/nester.env
sudo nano /opt/seahawks/config/nester.env
sudo install -o root -g root -m 0644 nester/config/nester.service /etc/systemd/system/nester.service
sudo systemctl daemon-reload
sudo systemctl enable --now nester
sudo systemctl status nester
```

L'unité utilise Gunicorn sur l'interface locale uniquement, applique
`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome` et limite les répertoires
en écriture aux dossiers `storage/` et `logs/`. Nginx reste le seul point TLS
accessible sur le réseau.

## Tableau de bord

Le tableau de bord est intégré à Flask. Démarrer Nester, puis ouvrir
`http://127.0.0.1:5000/` dans le navigateur. La page affiche l'état, la version,
le dernier contact et le résultat du dernier scan des sondes configurées.
Cliquer sur une sonde ouvre sa page de détail et lit directement le dernier
rapport accepté stocké dans `nester/storage/reports/`.
`GET /api/v1/probes/<probe_id>/latest-report` expose aussi ce dernier rapport.
En déploiement, publier cette page uniquement derrière le proxy interne ou le
VPN d'administration existant : ne pas exposer l'inventaire des sondes sur un
endpoint public.

## Tests

```powershell
python -m unittest discover -s nester/tests -v
```

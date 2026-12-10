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

## Tableau de bord

Le tableau de bord est intégré à Flask. Démarrer Nester, puis ouvrir
`http://127.0.0.1:5000/` dans le navigateur. La page affiche l'état, la version,
le dernier contact et le résultat du dernier scan des sondes configurées.
En déploiement, publier cette page uniquement derrière le proxy interne ou le
VPN d'administration existant : ne pas exposer l'inventaire des sondes sur un
endpoint public.

## Tests

```powershell
python -m unittest discover -s nester/tests -v
```

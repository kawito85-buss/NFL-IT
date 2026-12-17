# Rapport d’avancement — Nester / Harvester

## Travaux réalisés dans le code

- Ajout de la page de détail d’une sonde et d’une route pour lire son dernier rapport accepté.
- Ajout de la journalisation JSON côté Nester, avec rotation des fichiers.
- Préparation de la configuration Nginx, du service systemd non-root et de Gunicorn.
- Ajout de tests pour la réception, les rejets, les sondes muettes et le service systemd.
- Ajout dans le dépôt de la prise en charge de plusieurs empreintes SHA-256 par sonde pour permettre une rotation de token sans période d’indisponibilité. **Cette version n’est pas encore déployée dans `/opt/nester/app`.**

Fichiers concernés :

- `nester/src/api/reports.py`
- `nester/src/log.py`
- `nester/templates/probe_detail.html`
- `nester/config/nginx-seahawks.conf`
- `nester/tests/test_reports.py`

**Validation locale après prise en charge de la rotation : 27 tests réussis.**

## Choix techniques et fonctionnement

- **Langage et framework :** Python avec Flask. Flask fournit les routes HTTP de réception et de consultation ainsi que le rendu des pages HTML, sans ajouter un framework frontend distinct. Le projet utilise aussi `jsonschema` pour valider le contrat JSON et SQLite pour conserver les rapports reçus et l’état des sondes.
- **Hachage des tokens :** SHA-256 sur les octets UTF-8 du token (`hashlib.sha256(token.encode("utf-8"))`). Nester compare les empreintes avec `hmac.compare_digest`. Le token en clair reste côté Harvester ; Nester ne conserve que son empreinte. Cette méthode convient aux tokens aléatoires à forte entropie utilisés ici.
- **Stockage :**

  ```text
  nester/
    storage/
      nester.sqlite3
      reports/
        <report_id>.json
    logs/
      nester.log
      nester.log.1 ... nester.log.5
  ```

  En déploiement, le chemin correspondant est `/opt/nester/app/nester/`.
- **Page de détail :** le lien d’une sonde mène à `/probes/<probe_id>`. Pour la sonde `harvester-sea-01`, l’adresse est `https://nester.seahawks.lab/probes/harvester-sea-01`. L’API du dernier rapport accepté est `GET /api/v1/probes/<probe_id>/latest-report`.

### Création et révocation d’un token

Pour créer un nouveau token aléatoire sur une machine de confiance :

```bash
TOKEN=$(openssl rand -hex 32)
HASH=$(printf '%s' "$TOKEN" | sha256sum | awk '{print $1}')
printf 'Token à configurer côté Harvester : %s\nHash à configurer côté Nester : %s\n' "$TOKEN" "$HASH"
```

Le token affiché est configuré en clair côté Harvester. Côté Nester, ajouter son hash à l’entrée du `probe_id` dans `NESTER_TOKEN_HASHES`, dans `/opt/seahawks/config/nester.env`, puis appliquer avec :

```bash
sudo systemctl restart nester
```

Pour révoquer un token, retirer l’entrée correspondante de `NESTER_TOKEN_HASHES` sans effacer celles des autres sondes, retirer le token en clair de la configuration Harvester, puis redémarrer les services concernés.

Le token est affiché localement : le transmettre uniquement par message privé, jamais comme argument de commande ni dans un dépôt, puis effacer l’affichage du terminal avec `clear`. Le fichier Nester `/opt/seahawks/config/nester.env` contient les empreintes, pas le token. Droits recommandés : propriétaire `root`, groupe `nester`, mode `0640` (`sudo chown root:nester ...` puis `sudo chmod 0640 ...`).

**Rotation sans coupure — disponible après déploiement uniquement :** la version actuelle du dépôt accepte l’ancien et le nouveau hash sous forme de liste, par exemple `{"harvester-sea-01":["<ancien-hash>","<nouveau-hash>"]}`. Procédure : ajouter le nouveau hash en gardant l’ancien, redémarrer Nester, remplacer le token dans la configuration Harvester, vérifier l’acceptation d’un rapport et le traitement de la file d’attente, puis supprimer l’ancien hash et redémarrer Nester. **Ne pas appliquer cette procédure à la VM tant que `/opt/nester/app` n’a pas été mis à jour avec cette version.**

## Déploiement sur la VM Nester

- Nester tourne maintenant avec Gunicorn sur `127.0.0.1:8000`.
- Le service systemd a été corrigé pour pointer vers `/opt/nester/app` ; il est actif.
- Nginx a été configuré pour transmettre les requêtes vers le port 8000.
- Le test HTTPS avec le nom d’hôte configuré a renvoyé **HTTP 200**.
- Le certificat de test est signé par une CA privée, porte le SAN `nester.seahawks.lab` et a été validé avec OpenSSL.
- La configuration Nginx du dépôt écoute sur 443, autorise TLS 1.2 et 1.3, utilise `/etc/seahawks/certs/nester.crt` et `.key`, et transmet à Gunicorn sur `127.0.0.1:8000`. Les versions installées de Nginx et OpenSSL restent à relever sur la VM (`nginx -v`, `openssl version`).

L’unité systemd de la VM se trouve dans `/etc/systemd/system/nester.service`. Elle exécute le code de `/opt/nester/app`, qui peut être différent du dépôt `~/NFL-IT`. Il reste à vérifier que cette copie contient bien les dernières modifications.

## Difficultés rencontrées et démonstration

- Le premier certificat auto-signé n’était pas approuvé et ne portait pas le bon nom DNS. Une CA de test et un certificat serveur avec le SAN `nester.seahawks.lab` ont été générés ; la CA publique a été transférée et son empreinte vérifiée avec le collègue.
- Nginx renvoyait initialement 502 car son upstream visait le port 5000 alors que Gunicorn écoutait sur 8000. La configuration a été corrigée, puis le test HTTPS a répondu 200.
- Le premier redémarrage systemd a échoué car les chemins vers Gunicorn et `nester/logs` étaient inexistants. L’unité a ensuite été alignée sur `/opt/nester/app` et le service est actif.
- Captures à produire pour la soutenance : tableau « État des sondes » avec `harvester-sea-01` en ligne et page `/probes/harvester-sea-01` affichant le rapport `6b87b278-6993-4814-8b32-1ddf30046fe7`. Vérifier cet ID et son affichage sur la copie déployée avant la capture.

## Certificat TLS

- Le certificat public `ca.crt` a été copié sur le PC et envoyé au collègue.
- Les empreintes comparées correspondent ; le collègue a confirmé la même empreinte SHA-256.

La clé privée `ca.key` reste sur Nester : **ne pas la transmettre**. Cette CA est temporaire, pour les tests ; ce n’est pas la CA officielle du cours.

## État de l’intégration Harvester

- Selon le dernier retour du collègue, le certificat est installé côté sonde via `SEAHAWKS_CA_BUNDLE`, le token est accepté, **307 rapports ont été reçus** et aucun rapport ne reste en attente.
- La résolution du nom fonctionne côté sonde via `/etc/hosts`. La résolution depuis Windows reste à vérifier ; le dernier `ping` rapporté avait été lancé depuis la VM Nester, pas depuis Windows. Le navigateur Windows doit aussi faire confiance à la CA publique pour éviter l’avertissement de certificat.
- Aucun doublon n’ayant été observé, les rapports reçus ont été acceptés (201) ; aucun retour 409 n’a encore été testé en pratique.
- Avant la capture de démonstration, vérifier que `/opt/nester/app` contient bien la page de détail et les derniers changements du dépôt `~/NFL-IT`.

Les rapports reçus sont normalement stockés dans `/opt/nester/app/nester/storage/reports/`.

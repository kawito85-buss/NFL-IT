# Rapport d’avancement — Nester / Harvester

## Travaux réalisés dans le code

- Ajout de la page de détail d’une sonde et d’une route pour lire son dernier rapport accepté.
- Ajout de la journalisation JSON côté Nester, avec rotation des fichiers.
- Préparation de la configuration Nginx, du service systemd non-root et de Gunicorn.
- Ajout de tests pour la réception, les rejets, les sondes muettes et le service systemd.

Fichiers concernés :

- `nester/src/api/reports.py`
- `nester/src/log.py`
- `nester/templates/probe_detail.html`
- `nester/config/nginx-seahawks.conf`
- `nester/tests/test_reports.py`

**Validation locale : 26 tests réussis.**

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
- **Page de détail :** le lien d’une sonde mène à `/probes/<probe_id>`, par exemple `/probes/harvester-601`. L’API du dernier rapport accepté est `GET /api/v1/probes/<probe_id>/latest-report`.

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

Pour révoquer un token, retirer l’entrée correspondante de `NESTER_TOKEN_HASHES` sans effacer celles des autres sondes, retirer le token en clair de la configuration Harvester, puis redémarrer les services concernés. Pour une rotation, générer un nouveau token/hash et remplacer les deux valeurs de façon coordonnée.

## Déploiement sur la VM Nester

- Nester tourne maintenant avec Gunicorn sur `127.0.0.1:8000`.
- Le service systemd a été corrigé pour pointer vers `/opt/nester/app` ; il est actif.
- Nginx a été configuré pour transmettre les requêtes vers le port 8000.
- Le test HTTPS avec le nom d’hôte configuré a renvoyé **HTTP 200**.
- Le certificat de test est signé par une CA privée, porte le SAN `nester.seahawks.lab` et a été validé avec OpenSSL.

L’unité systemd de la VM se trouve dans `/etc/systemd/system/nester.service`. Elle exécute le code de `/opt/nester/app`, qui peut être différent du dépôt `~/NFL-IT`. Il reste à vérifier que cette copie contient bien les dernières modifications.

## Certificat TLS

- Le certificat public `ca.crt` a été copié sur le PC et envoyé au collègue.
- Les empreintes comparées correspondent ; le collègue a confirmé la même empreinte SHA-256.

La clé privée `ca.key` reste sur Nester : **ne pas la transmettre**. Cette CA est temporaire, pour les tests ; ce n’est pas la CA officielle du cours.

## État de l’intégration Harvester

- Selon le dernier retour du collègue, le certificat est installé côté sonde via `SEAHAWKS_CA_BUNDLE`, le token est accepté, **307 rapports ont été reçus** et aucun rapport ne reste en attente.
- La résolution du nom fonctionne côté sonde via `/etc/hosts`. La résolution depuis Windows reste à vérifier ; le dernier `ping` rapporté avait été lancé depuis la VM Nester, pas depuis Windows.
- Aucun doublon n’ayant été observé, les rapports reçus ont été acceptés (201) ; aucun retour 409 n’a encore été testé en pratique.
- Avant la capture de démonstration, vérifier que `/opt/nester/app` contient bien la page de détail et les derniers changements du dépôt `~/NFL-IT`.

Les rapports reçus sont normalement stockés dans `/opt/nester/app/nester/storage/reports/`.

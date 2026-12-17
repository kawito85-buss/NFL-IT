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

## Déploiement sur la VM Nester

- Nester tourne maintenant avec Gunicorn sur `127.0.0.1:8000`.
- Le service systemd a été corrigé pour pointer vers `/opt/nester/app` ; il est actif.
- Nginx a été configuré pour transmettre les requêtes vers le port 8000.
- Le test HTTPS avec le nom d’hôte configuré a renvoyé **HTTP 200**.

L’unité systemd de la VM se trouve dans `/etc/systemd/system/nester.service`. Elle exécute le code de `/opt/nester/app`, qui peut être différent du dépôt `~/NFL-IT`. Il reste à vérifier que cette copie contient bien les dernières modifications.

## Certificat TLS

- Création d’une CA de test et d’un certificat serveur pour `nester.seahawks.lab`.
- La vérification OpenSSL a réussi et le certificat contient le SAN attendu.
- Le certificat public `ca.crt` a été copié sur le PC et envoyé au collègue.
- Les empreintes comparées correspondent.

La clé privée `ca.key` reste sur Nester : **ne pas la transmettre**. Cette CA est temporaire, pour les tests ; ce n’est pas la CA officielle du cours.

## Reste à faire

1. Vérifier la résolution de `nester.seahawks.lab` depuis **Windows et la VM Harvester**. Le dernier `ping` a été exécuté dans la VM Nester, où le nom ne se résolvait pas ; le mapping Windows n’a donc pas encore été confirmé depuis Windows.
2. Installer `ca.crt` côté Harvester, configurer `SEAHAWKS_CA_BUNDLE` et l’URL `https://nester.seahawks.lab/api/v1/reports`.
3. Confirmer que le token en clair du Harvester correspond au hash configuré côté Nester.
4. Effectuer un vrai envoi et vérifier un retour **201** ou **409**, puis contrôler le rapport enregistré.

Les rapports reçus sont normalement stockés dans `/opt/nester/app/nester/storage/reports/`.

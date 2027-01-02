# Procédures N2 complémentaires — Seahawks Harvester

Complément du runbook N1/N2, pour deux opérations rares. À faire avec le compte administrateur
de la sonde, après un instantané de la VM.

## 1. Ajouter un compte technicien

1. Créer le compte : `sudo adduser <compte>`
2. L'ajouter au groupe : `sudo usermod -aG seahawks-view <compte>`
3. Vérifier : `id <compte>` doit afficher le groupe `seahawks-view`.
4. Installer sa clé publique SSH dans `/home/<compte>/.ssh/authorized_keys` : dossier en 700,
   fichier en 600, propriétaire le compte. La sonde refuse les connexions SSH par mot de passe.
5. Faire tester `seahawks-status` et `seahawks-collect` au technicien.

## 2. Faire confiance au certificat du Nester

Le Nester utilise un certificat signé par une autorité de test (« Seahawks Nester Test CA »).
La sonde doit recevoir le certificat public de cette autorité (`ca.crt`). Elle ne désactive
jamais la vérification TLS.

1. **Centre :** remettre `ca.crt` (certificat public seulement, jamais la clé privée) et
   l'empreinte SHA-256 du fichier d'origine.
2. **Poste du technicien :** copier le fichier vers la sonde.

   ```bash
   scp ca.crt <compte>@<adresse de la sonde>:/tmp/nester-ca.crt
   ```

3. **Sonde :** vérifier l'absence de clé privée (la première commande doit afficher `0`), puis
   lire l'empreinte. Elle doit être identique à celle donnée par le centre.

   ```bash
   grep -c "PRIVATE KEY" /tmp/nester-ca.crt
   openssl x509 -in /tmp/nester-ca.crt -noout -subject -issuer -dates -fingerprint -sha256
   ```

4. **Sonde :** tester le serveur. Un code HTTP affiché signifie que la vérification réussit.

   ```bash
   curl --cacert /tmp/nester-ca.crt -sS -o /dev/null -w '%{http_code}\n' https://nester.seahawks.lab/
   ```

5. **Sonde :** installer le fichier, puis supprimer la copie.

   ```bash
   sudo install -o seahawks -g seahawks -m 644 /tmp/nester-ca.crt /opt/seahawks/config/nester-ca.pem
   rm /tmp/nester-ca.crt
   ```

6. **Sonde :** dans `/opt/seahawks/config/.env`, renseigner
   `SEAHAWKS_CA_BUNDLE=/opt/seahawks/config/nester-ca.pem`, puis lancer `seahawks-collect`.

Si le nom `nester.seahawks.lab` n'est pas résolu (« Could not resolve host »), demander une
entrée DNS à l'administrateur réseau. En dépannage, une ligne dans `/etc/hosts` de la sonde
convient, à noter dans le compte rendu.

# Seahawks Monitoring

Supervision des 32 franchises de NFL IT : une sonde sur chaque site, un centre qui les suit toutes.
Projet MSPR TPRE552, Bachelor Cyb3r Xp, EPSI Nantes.

| Composant | Rôle | Documentation |
|---|---|---|
| **Seahawks Harvester** | sonde locale : scan du réseau, latence, rapport JSON, tableau de bord | [`harvester/README.md`](harvester/README.md) |
| **Seahawks Nester** | centre : reçoit et contrôle les rapports, affiche l'état des sondes | [`nester/README.md`](nester/README.md) |

La sonde envoie ses rapports au centre en HTTPS, avec un token par sonde et une empreinte SHA-256.
Si le centre ne répond pas, elle les garde et les renvoie plus tard. Les règles sont fixées dans le
[contrat d'échange](contrat/CONTRAT_ECHANGE.md).

## Organisation du dépôt

```text
contrat/     contrat d'échange, schéma JSON, validateur
docs/        note de cadrage, conventions, fiche de recette
harvester/   code de la sonde, installateur, tests
nester/      code du centre, configuration, tests
scripts/     construction de l'archive de livraison
```

## Tests

Depuis la racine du dépôt :

```bash
python -m pip install -r harvester/requirements.txt -r nester/requirements.txt
python -m unittest discover -s harvester/tests
python -m unittest discover -s nester/tests
```

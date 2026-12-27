#!/usr/bin/env bash
# build_release.sh — construit l'archive .zip à rendre pour la MSPR (T-09)
#
# Usage, depuis n'importe quel dossier du dépôt (Linux, ou Git Bash sous Windows) :
#   bash scripts/build_release.sh
#
# Avant de lancer : déposer dans livrables/ les documents exportés
#   Rapport_de_travail.pdf   Runbook_N1_N2.pdf   Soutenance.pdf (ou .pptx)
#
# L'archive contient ces documents et le code du dernier commit : un fichier non
# versionné (.env, journaux, base locale) ne peut donc pas s'y glisser.
# Résultat : dist/Seahawks_Monitoring_vX.Y.Z.zip et son empreinte .sha256

set -euo pipefail

fail() { echo "ERREUR : $*" >&2; exit 1; }

cd "$(git rev-parse --show-toplevel)"

read -r VERSION _ < harvester/VERSION || true
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "version illisible dans harvester/VERSION"

# 1. Le code archivé doit être celui qui est versionné.
[ -z "$(git status --porcelain --untracked-files=no)" ] \
    || fail "modifications non enregistrées : faire un commit d'abord"

# 2. Les trois documents doivent être présents et non vides.
SUPPORT=livrables/Soutenance.pdf
[ -s "$SUPPORT" ] || SUPPORT=livrables/Soutenance.pptx
DOCS=(livrables/Rapport_de_travail.pdf livrables/Runbook_N1_N2.pdf "$SUPPORT")
for doc in "${DOCS[@]}"; do
    [ -s "$doc" ] || fail "document manquant ou vide : $doc"
done

# 3. Aucun secret versionné.
SECRETS="$(git ls-files | grep -E '(^|/)\.env$|\.(key|pem|p12|sqlite3?|db)$' || true)"
[ -z "$SECRETS" ] || fail "fichier sensible dans le dépôt : $SECRETS"
if git grep -qI -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' HEAD; then
    fail "clé privée trouvée dans le dépôt"
fi

# 4. Laissés de côté : la note d'avancement interne et les fichiers vides
#    (les .gitkeep et __init__.py sont utiles).
EXCLUDE=(":(exclude)docs/rapport-avancement-nester-harvester.md")
while IFS= read -r file; do
    case "$file" in *.gitkeep|*__init__.py) continue ;; esac
    [ -s "$file" ] || EXCLUDE+=(":(exclude)$file")
done < <(git ls-files)

# 5. Archive. autocrlf=false garde les fins de ligne Linux, même construite sous Windows.
NAME="Seahawks_Monitoring_v$VERSION"
mkdir -p dist
rm -f "dist/$NAME.zip" "dist/$NAME.zip.sha256"
ADD=()
for doc in "${DOCS[@]}"; do ADD+=("--add-file=$doc"); done
git -c core.autocrlf=false archive --format=zip \
    --prefix="$NAME/documents/" "${ADD[@]}" --prefix="$NAME/" \
    -o "dist/$NAME.zip" HEAD -- . "${EXCLUDE[@]}"
(cd dist && sha256sum "$NAME.zip" > "$NAME.zip.sha256")

echo "Archive prête : dist/$NAME.zip"
echo "Commit        : $(git rev-parse --short HEAD)"
echo "SHA-256       : $(cut -d' ' -f1 "dist/$NAME.zip.sha256")"

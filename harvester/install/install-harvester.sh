#!/bin/bash
# install-harvester.sh — installation et mise à jour de la sonde Seahawks Harvester (H-15)
#
# Installe une sonde complète sur une Debian 13 neuve, toujours de la même façon :
# paquets, comptes, arborescence et droits, code (git), environnement Python,
# configuration, commandes des techniciens, règle sudo, service et minuteur systemd,
# réglages système. Le script est IDEMPOTENT : le relancer ne casse rien, et c'est
# aussi la procédure de MISE À JOUR (option --branch).
#
# Le token du Nester n'est JAMAIS demandé ni passé en argument (il finirait dans
# l'historique du shell et la liste des processus) : le script crée
# /opt/seahawks/config/.env à compléter, puis on relance le script.
#
# Usage (root) :
#   bash install-harvester.sh [--branch main] [--repo URL] [--skip-packages]
#
# Sur une VM neuve :
#   curl -fsSLO https://raw.githubusercontent.com/kawito85-buss/NFL-IT/main/harvester/install/install-harvester.sh
#   less install-harvester.sh          # lire avant d'exécuter (jamais « curl | bash »)
#   sudo bash install-harvester.sh
#   sudo nano /opt/seahawks/config/.env  # SEAHAWKS_PROBE_ID, SEAHAWKS_SCAN_NETWORK, URL, token…
#   sudo bash install-harvester.sh       # vérifie la configuration et démarre le minuteur
#
# Codes de sortie : 0 installation terminée et minuteur démarré ;
#                   3 installation terminée mais .env à compléter ;
#                   1 erreur (le message indique l'étape).

set -Eeuo pipefail

REPO="https://github.com/kawito85-buss/NFL-IT.git"
BRANCH="main"
SKIP_PACKAGES=0

BASE=/opt/seahawks
APP="$BASE/app"
CODE="$APP/NFL-IT"
VENV="$APP/.venv"
ENV_FILE="$BASE/config/.env"
SERVICE=seahawks-harvester.service
TIMER=seahawks-harvester.timer
STEPS=12
STEP=0

usage() {
    sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --branch) BRANCH="${2:?--branch attend un nom de branche}"; shift 2 ;;
        --repo) REPO="${2:?--repo attend une adresse}"; shift 2 ;;
        --skip-packages) SKIP_PACKAGES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Option inconnue : $1 (voir --help)" >&2; exit 1 ;;
    esac
done
case "$BRANCH" in
    *[!A-Za-z0-9._/-]*|-*|'') echo "Nom de branche invalide : $BRANCH" >&2; exit 1 ;;
esac

step() { STEP=$((STEP + 1)); echo; echo "[$STEP/$STEPS] $*"; }
info() { echo "      $*"; }
warn() { echo "      ATTENTION : $*" >&2; }
fail() { echo "      ERREUR : $*" >&2; exit 1; }
# Commandes lancées sous le compte seahawks avec un environnement VIDE : rien de
# l'environnement de root (jetons, variables diverses) n'est transmis, sauf le proxy
# éventuel du réseau, nécessaire à git et pip.
as_seahawks() {
    local keep=() var
    for var in http_proxy https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY; do
        [ -n "${!var:-}" ] && keep+=("$var=${!var}")
    done
    runuser -u seahawks -- env -i HOME="$BASE" PATH=/usr/local/bin:/usr/bin:/bin \
        LANG=C.UTF-8 "${keep[@]}" "$@"
}
has_systemd() { [ -d /run/systemd/system ]; }

trap 'echo "ERREUR à l étape $STEP/$STEPS (commande : $BASH_COMMAND) : installation interrompue." >&2' ERR

# ----------------------------------------------------------------------
step "Vérifications"
[ "$(id -u)" -eq 0 ] || fail "à lancer en root (sudo bash $0)"
if [ -r /etc/os-release ]; then
    . /etc/os-release
    if [ "${ID:-}" = debian ] && [ "${VERSION_ID:-}" = 13 ]; then
        info "Debian 13 (${VERSION_CODENAME:-trixie}) : système de référence"
    else
        warn "système ${PRETTY_NAME:-inconnu} : seul Debian 13 est validé"
    fi
fi
info "dépôt : $REPO — branche : $BRANCH"

# ----------------------------------------------------------------------
step "Paquets système"
if [ "$SKIP_PACKAGES" -eq 1 ]; then
    info "ignoré (--skip-packages)"
else
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -y -q --no-install-recommends \
        nmap python3 python3-venv git sudo ca-certificates
fi
for tool in nmap python3 git runuser visudo install; do
    command -v "$tool" >/dev/null || fail "commande $tool introuvable"
done
info "nmap $(nmap --version | awk 'NR==1 {print $3}'), $(python3 --version)"

# ----------------------------------------------------------------------
step "Comptes et groupes"
if id seahawks >/dev/null 2>&1; then
    info "compte seahawks déjà présent"
else
    # Compte système, sans shell ni fichiers par défaut (.bashrc…) dans son dossier.
    useradd --system --user-group --home-dir "$BASE" --no-create-home \
            --shell /usr/sbin/nologin --comment "Seahawks Harvester" seahawks
    info "compte seahawks créé (système, nologin)"
fi
getent group seahawks-view >/dev/null || { groupadd --system seahawks-view; info "groupe seahawks-view créé"; }
info "lecture seule des résultats : usermod -aG seahawks-view <compte du technicien>"

# ----------------------------------------------------------------------
step "Arborescence et droits"
install -d -o seahawks -g seahawks-view -m 710 "$BASE"
for dir in app config data logs reports reports/outbox reports/rejected; do
    install -d -o seahawks -g seahawks -m 750 "$BASE/$dir"
done
install -d -o seahawks -g seahawks-view -m 2750 "$BASE/www"
# Fichiers cachés éventuels d'une ancienne installation manuelle : fermés (constat H-10).
find "$BASE" -maxdepth 1 -name '.*' ! -name . -exec chmod -R go-rwx {} +
info "/opt/seahawks 710 ; app config data logs reports 750 ; www 2750 (setgid)"

# ----------------------------------------------------------------------
step "Code de la sonde (git)"
if [ -d "$CODE/.git" ]; then
    as_seahawks git -C "$CODE" fetch --quiet origin
    if as_seahawks git -C "$CODE" rev-parse --verify --quiet "refs/heads/$BRANCH" >/dev/null; then
        as_seahawks git -C "$CODE" checkout --quiet "$BRANCH"
        as_seahawks git -C "$CODE" merge --quiet --ff-only "origin/$BRANCH" \
            || fail "mise à jour impossible sans écraser des modifications locales dans $CODE"
    else
        as_seahawks git -C "$CODE" checkout --quiet --track "origin/$BRANCH"
    fi
    info "code mis à jour"
else
    as_seahawks git clone --quiet --branch "$BRANCH" "$REPO" "$CODE"
    info "code cloné"
fi
chmod -R g-w,o-rwx "$CODE"
info "version : $(cat "$CODE/harvester/VERSION") (commit $(as_seahawks git -C "$CODE" rev-parse --short HEAD))"

# ----------------------------------------------------------------------
step "Environnement Python"
[ -x "$VENV/bin/python" ] || as_seahawks python3 -m venv "$VENV"
as_seahawks "$VENV/bin/pip" install --quiet --no-cache-dir --disable-pip-version-check \
    -r "$CODE/harvester/requirements.txt"
chmod -R g-w,o-rwx "$VENV"
info "dépendances installées dans $VENV (versions exactes de requirements.txt)"

# ----------------------------------------------------------------------
step "Configuration (.env)"
if [ -f "$ENV_FILE" ]; then
    info ".env existant conservé (jamais écrasé)"
else
    install -o seahawks -g seahawks -m 600 "$CODE/harvester/config/.env.example" "$ENV_FILE"
    info ".env créé à partir de .env.example : à compléter"
fi
chown seahawks:seahawks "$ENV_FILE"
chmod 600 "$ENV_FILE"

# ----------------------------------------------------------------------
step "Commandes des techniciens"
install -o root -g root -m 755 "$CODE"/harvester/bin/seahawks-status \
    "$CODE"/harvester/bin/seahawks-dashboard "$CODE"/harvester/bin/seahawks-collect /usr/local/bin/
info "seahawks-status, seahawks-dashboard, seahawks-collect dans /usr/local/bin"

# ----------------------------------------------------------------------
step "Règle sudo (collecte à la demande)"
visudo -cqf "$CODE/harvester/systemd/seahawks-collect.sudoers" || fail "règle sudo invalide : non installée"
install -o root -g root -m 440 "$CODE/harvester/systemd/seahawks-collect.sudoers" /etc/sudoers.d/seahawks-collect
info "seahawks-view : uniquement « systemctl start $SERVICE »"

# ----------------------------------------------------------------------
step "Service et minuteur systemd"
INTERVAL=$(sed -n 's/^SEAHAWKS_INTERVAL_MINUTES=\([0-9]\{1,4\}\)[[:space:]]*$/\1/p' "$ENV_FILE" | tail -n 1)
if [ -z "$INTERVAL" ] || [ "$INTERVAL" -lt 1 ] || [ "$INTERVAL" -gt 1440 ]; then
    INTERVAL=15
    warn "SEAHAWKS_INTERVAL_MINUTES absent ou invalide : minuteur réglé sur 15 min"
fi
install -o root -g root -m 644 "$CODE/harvester/systemd/$SERVICE" /etc/systemd/system/
sed -e "s/^OnUnitActiveSec=.*/OnUnitActiveSec=${INTERVAL}min/" \
    -e "s/^Description=.*/Description=Seahawks Harvester : collecte toutes les ${INTERVAL} minutes/" \
    "$CODE/harvester/systemd/$TIMER" > /etc/systemd/system/$TIMER
chmod 644 /etc/systemd/system/$TIMER
info "minuteur : 2 min après le démarrage, puis toutes les $INTERVAL min (valeur du .env)"
if has_systemd; then
    systemctl daemon-reload
else
    warn "systemd n'est pas le système d'init ici : service et minuteur installés mais non activés"
fi

# ----------------------------------------------------------------------
step "Réglages système (ping non privilégié, LLMNR)"
GID=$(getent group seahawks | cut -d: -f3)
read -r LOW HIGH < /proc/sys/net/ipv4/ping_group_range
if [ "$GID" -ge "$LOW" ] && [ "$GID" -le "$HIGH" ]; then
    info "ping non privilégié déjà autorisé pour seahawks (plage $LOW $HIGH)"
else
    if [ "$LOW" -gt "$HIGH" ]; then NEW="$GID $GID"; else
        NEW="$(( LOW < GID ? LOW : GID )) $(( HIGH > GID ? HIGH : GID ))"
    fi
    echo "net.ipv4.ping_group_range = $NEW" > /etc/sysctl.d/60-seahawks-ping.conf
    sysctl -q -p /etc/sysctl.d/60-seahawks-ping.conf || warn "réglage appliqué au prochain démarrage"
    info "ping non privilégié autorisé pour le groupe seahawks (plage $NEW)"
fi
if [ -f /etc/systemd/resolved.conf ] || { has_systemd && systemctl is-active --quiet systemd-resolved; }; then
    install -d -m 755 /etc/systemd/resolved.conf.d
    printf '[Resolve]\n# Seahawks (H-04, H-15) : noms d hôtes par le DNS uniquement.\nLLMNR=no\n' \
        > /etc/systemd/resolved.conf.d/60-seahawks-no-llmnr.conf
    has_systemd && systemctl try-restart systemd-resolved || true
    info "LLMNR désactivé (systemd-resolved)"
else
    info "systemd-resolved absent : LLMNR non utilisé"
fi

# ----------------------------------------------------------------------
step "Contrôle de la configuration et démarrage"
if CHECK=$(as_seahawks "$VENV/bin/python" "$CODE/harvester/src/config.py" 2>&1); then
    info "configuration valide"
    if has_systemd; then
        systemctl enable --quiet "$TIMER"
        systemctl restart "$TIMER"
        info "minuteur actif : $(systemctl show -p NextElapseUSecRealtime --value "$TIMER" 2>/dev/null || echo '?')"
    fi
    echo
    echo "Installation terminée. Vérifier : systemctl list-timers $TIMER ; seahawks-collect (technicien)"
    exit 0
else
    has_systemd && systemctl disable --quiet --now "$TIMER" 2>/dev/null || true
    warn "configuration incomplète ou invalide — le minuteur n'est PAS démarré :"
    echo "$CHECK" | sed 's/^/        /' >&2
    echo
    RERUN="sudo bash $0 --branch $BRANCH"
    [ "$REPO" = "https://github.com/kawito85-buss/NFL-IT.git" ] || RERUN="$RERUN --repo $REPO"
    echo "Compléter $ENV_FILE (sudo nano $ENV_FILE), puis relancer : $RERUN"
    exit 3
fi

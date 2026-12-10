#!/usr/bin/env bash
# Démo de bout en bout avec le VRAI nftables, dans un espace de noms réseau jetable.
# Rien ne touche au pare-feu de la machine : tout disparaît à la fin du script.
#   PY=/chemin/vers/python bash demo/enforce_demo.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# Interpréteur Python : $PY s'il est donné, sinon le venv du projet, sinon python3.
if [ -z "${PY:-}" ]; then
  if [ -x "$ROOT/venv/bin/python" ]; then PY="$ROOT/venv/bin/python"; else PY="$(command -v python3 || true)"; fi
fi
# Chemin ABSOLU (sans suivre les liens : un venv repose sur un lien symbolique) car le script
# change de dossier plus bas ; un chemin relatif ne serait plus valide.
PY="$(command -v "$PY" || true)"
[ -n "$PY" ] || { echo "Python introuvable : renseigne PY=/chemin/vers/python" >&2; exit 1; }
PY="$(realpath -s "$PY")"
export PY ROOT

# Contrôles préalables, avec un message clair plutôt qu'une erreur obscure.
command -v nft >/dev/null || { echo "nft introuvable : sudo apt install nftables" >&2; exit 1; }
command -v ip  >/dev/null || { echo "ip introuvable : sudo apt install iproute2" >&2; exit 1; }
"$PY" -c "import fastapi, asyncssh, uvicorn" 2>/dev/null || { echo "Dépendances manquantes pour $PY : pip install -r requirements.txt" >&2; exit 1; }
unshare -Urn true 2>/dev/null || {
  echo "Impossible de créer un espace de noms réseau sans root." >&2
  echo "Réessaie avec : sudo env PY=\"$PY\" bash demo/enforce_demo.sh" >&2; exit 1; }

exec unshare -Urn bash -c '
set -u
W=$(mktemp -d); cd "$W"
export PYTHONPATH="$ROOT"
export CERBERUS_API_KEY=demo-key-0123456789abcdef
export CERBERUS_MODE=enforce CERBERUS_WHITELIST=10.99.0.3 CERBERUS_BLOCK_TTL=12
export CERBERUS_DB="sqlite:///$W/c.db"
trap "kill \$(jobs -p) 2>/dev/null" EXIT

ip link set lo up
for a in 1 2 3; do ip addr add 10.99.0.$a/32 dev lo; done

$PY -m uvicorn cerberus.main:app --host 127.0.0.1 --port 8000 --log-level warning >"$W/api.log" 2>&1 &
for i in $(seq 60); do $PY -c "import urllib.request as u; u.urlopen(\"http://127.0.0.1:8000/health\")" 2>/dev/null && break; sleep 0.2; done
CERBERUS_DECOY_BIND=10.99.0.1 $PY -m cerberus.decoy_ssh >"$W/decoy.log" 2>&1 &
sleep 1.5
echo "== mode de l API : $($PY -c "import urllib.request as u;print(u.urlopen(\"http://127.0.0.1:8000/health\").read().decode())")"

echo; echo "== 1. Force brute depuis 10.99.0.2 (non protégée) =="
$PY "$ROOT/demo/attacker.py" 10.99.0.2 until-blocked
echo "-- vrai nftables, set blocked4 juste après le blocage :"
nft list set inet cerberus blocked4 | sed "s/^/   /"

echo; echo "== 2. Même force brute depuis 10.99.0.3 (liste blanche) =="
$PY "$ROOT/demo/attacker.py" 10.99.0.3 40

echo; echo "== 3. Attente de l expiration (14 s), puis 10.99.0.2 réessaie =="
sleep 14
$PY "$ROOT/demo/attacker.py" 10.99.0.2 2
echo "-- nftables après expiration :"; nft list set inet cerberus blocked4 | sed "s/^/   /"

echo; echo "== 4. État final vu par l API =="
$PY "$ROOT/demo/report.py"
echo; echo "== journaux d erreurs (doivent être vides) =="; grep -iE "error|traceback" "$W"/*.log | head -5 || true
'

# Cerberus

[![tests](https://github.com/thibaultpy2006-ai/cerberus/actions/workflows/tests.yml/badge.svg)](https://github.com/thibaultpy2006-ai/cerberus/actions/workflows/tests.yml)

Framework de **tromperie défensive et de réponse automatisée** : de faux services (leurres) détectent un attaquant, un score explicable évalue sa dangerosité, et un moteur de réponse le bloque, avec des garde-fous.

> Projet d'apprentissage en cybersécurité défensive (SOC / Blue Team). Ce n'est pas un produit de production : voir [Limites connues](#limites-connues).

## Pourquoi des leurres ?

Aucun utilisateur légitime n'a de raison de toucher un faux service. Toute interaction est donc un signal : très peu d'alertes, mais presque toutes pertinentes. Cerberus enchaîne ensuite le tri et la réaction, comme le fait un SOC.

```
   DÉTECTER                 DÉCIDER                  AGIR
 ┌────────────┐         ┌───────────────┐        ┌────────────────┐
 │ Leurre SSH │ ──────▶ │ Scoring 0-100 │ ─────▶ │ Moteur SOAR    │
 │ (asyncssh) │ événe-  │ 4 critères,   │ score  │ liste blanche  │
 └────────────┘ ments   │ raisons +     │ ≥ 50   │ blocage 1 h    │
        │               │ MITRE ATT&CK  │        │ nftables       │
        ▼               └───────────────┘        └────────────────┘
   API FastAPI  ──▶  SQLite (Decoys · Events · Incidents · BlockedIPs)
```

## Démarrage rapide

```bash
python3 -m venv venv && venv/bin/pip install -r requirements.txt
venv/bin/pytest                                   # 58 tests

# API (mode SIMULATION par défaut : rien n'est bloqué pour de vrai)
export CERBERUS_API_KEY="une-cle-d-au-moins-16-caracteres"
venv/bin/uvicorn cerberus.main:app --port 8000

# Leurre SSH, dans un autre terminal (écoute sur 127.0.0.1:2222 par défaut)
venv/bin/python -m cerberus.decoy_ssh
```

Le code de l'application ne contient aucune clé codée en dur et l'API refuse de démarrer sans clé de 16 caractères minimum. Seul le script de démo utilise une clé jetable, dans son réseau isolé.

## Démo de bout en bout avec le vrai nftables

```bash
bash demo/enforce_demo.sh        # détecte le venv/ ; sinon : PY=/chemin/python bash demo/enforce_demo.sh
```

Le script crée un **espace de noms réseau jetable** (`unshare -Urn`, sans droits root) : les règles nftables n'affectent pas la machine et disparaissent à la fin. Résultat observé :

| Étape | Résultat |
|---|---|
| Force brute SSH depuis une IP non protégée | 15 tentatives refusées par le leurre, puis **silence** (paquets jetés) à la 16ᵉ |
| Pare-feu | `{ 10.99.0.2 timeout 12s ... }` dans le vrai set nftables |
| Même attaque depuis une IP en liste blanche | 40 tentatives, score 50 (high), **jamais bloquée** |
| Après expiration | le noyau retire l'entrée seul ; l'IP est de nouveau servie |

Prérequis : Linux, `nft`, `ip`, et les espaces de noms utilisateur non privilégiés. Vérifié sur un noyau 6.8, nftables 1.0.2, Python 3.10. **Non vérifié sur WSL2 ni sur une vraie carte réseau** (le trafic de la démo passe par l'interface de bouclage).

## Scoring

Des règles, pas du machine learning : chaque point a une raison lisible (renvoyée par l'API).

| Critère | Points |
|---|---|
| Gravité de l'action la plus grave | scan 5 · connect 8 · login_attempt 25 · command 30 |
| Répétition (5 min) | ≥3 évts : 6 · ≥5 : 12 · ≥10 : 20 · ≥30 : 25 |
| Diversité des leurres touchés | 2 : 10 · 3 ou plus : 20 |
| Contenu suspect (par famille) | 12 par famille, max 25 |

Niveaux : `low` < 30 ≤ `medium` < 50 ≤ `high`. Blocage à partir de `high`. Une force brute modérée (12 tentatives en 5 min) donne 45 ; soutenue (≥30) elle atteint 50. Tous les réglages sont en tête de `cerberus/scoring.py`.

Chaque incident est annoté avec les **techniques MITRE ATT&CK tentées** (T1110 Brute Force, T1046, T1105, etc., avec lien) ; cette annotation n'influence pas le score.

## API

Toutes les routes sauf `/health` exigent l'en-tête `X-API-Key`.

| Route | Rôle |
|---|---|
| `POST /decoys` | enregistrer un leurre |
| `POST /events` | recevoir un événement (valide, rattache à l'incident de l'IP, rescore, décide) |
| `GET /incidents` | incidents avec score, niveau, raisons, techniques ATT&CK |
| `GET /blocked` | blocages actifs (ou tous avec `?active_only=false`) |
| `POST /blocked/{id}/release` | levée manuelle par l'analyste |

## Garde-fous du blocage automatique

- **Simulation par défaut** : le moteur journalise « j'aurais bloqué X ». Le mode réel exige `CERBERUS_MODE=enforce`.
- **Liste blanche obligatoire en mode réel** (`CERBERUS_WHITELIST`) ; le loopback est toujours protégé. Les adresses IPv6 « mappées » (`::ffff:a.b.c.d`) ne contournent pas la liste.
- **Blocage temporaire** (1 h par défaut), expiré **par le noyau** (timeout nftables) même si l'application plante.
- **Un blocage actif par IP et un incident ouvert par IP**, garantis par des index uniques en base (pas seulement par le code).
- **Pas de shell** : les commandes `nft` sont lancées avec une liste d'arguments, l'IP est revalidée juste avant.
- **Entrées non fiables** : actions limitées à une liste fermée, payload tronqué à 4096 caractères, IP normalisée, clé d'API comparée en temps constant.
- Si le pare-feu échoue, l'IP n'est **pas** marquée « bloquée » dans la base.

## Limites connues

- **Pas de vraie validation sur WSL2/Kali ni sur une interface réseau physique** (voir la démo).
- **Pas de mémoire de récidive** : après expiration, un attaquant qui revient repart d'un incident neuf (score à zéro).
- **Détection par mots-clés, contournable** (encodage, obfuscation). Elle attrape les attaquants bruyants et les bots, pas les discrets.
- **ATT&CK est une heuristique** : un leurre voit des *tentatives*, pas des compromissions. Les identifiants ont été vérifiés le 2026-11-23 ; ATT&CK évolue.
- **Le leurre SSH est à faible interaction** : il refuse tout login, il n'observe donc ni commandes ni charges utiles (les familles de contenu sont testées sur le moteur de scoring, pas encore alimentées par un leurre qui accepterait une session).
- **Seuils calibrés à la main**, sans trafic réel prolongé. Les seuils de blocage sont à ajuster sur de vraies données.
- SQLite, un seul processus, **pas de migrations de schéma**, pas d'authentification par utilisateur, pas de chiffrement du trafic entre leurre et API (à placer derrière TLS).
- Pas de Dockerfile pour l'instant.

## Ce que ce projet n'est pas

Un honeypot comme Cowrie, OpenCanary ou T-Pot, ou la réponse active de Wazuh, existent déjà et sont plus complets. Cerberus reconstruit la chaîne complète (détection → tri → réponse) pour la comprendre de bout en bout.

## Feuille de route

- Mémoire de récidive, leurre HTTP, leurre SSH à interaction moyenne
- Alertes WebSocket et tableau de bord
- Dockerfile, migrations (Alembic)
- Validation sur interface réseau réelle

## Transparence

Ce projet a été conçu et validé module par module avec l'aide d'un assistant IA (Claude). Chaque module est accompagné de tests ; les choix de conception et leurs compromis sont documentés dans le code.

## Usage responsable

À déployer uniquement sur des systèmes dont vous êtes propriétaire ou responsable. Ne pas exposer le leurre sur un réseau sans l'avoir décidé explicitement (`CERBERUS_DECOY_BIND`). Le blocage réel peut vous couper vous-même : renseignez la liste blanche.

## Licence

MIT, voir [LICENSE](LICENSE).

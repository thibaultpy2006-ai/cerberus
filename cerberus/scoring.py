"""Module 2 : score de dangerosité d'une IP, de 0 à 100.

Choix de conception : des RÈGLES, pas du machine learning. Chaque point
du score a une raison lisible, donc on peut expliquer (à un client, à un
recruteur, à soi-même) pourquoi telle IP a eu 78. Un score qu'on ne sait
pas expliquer est inutilisable pour décider de bloquer quelqu'un.

Le score = somme de 4 critères plafonnés (30 + 25 + 20 + 25 = 100) :
  1. Gravité de l'action        (max 30)
  2. Répétition récente         (max 25)   -> force brute
  3. Diversité des leurres      (max 20)   -> balayage
  4. Contenu suspect du payload (max 25)   -> intention
"""
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .attack import techniques_for

# --- Réglages (tout est ici : on ajuste sans toucher à la logique) ----------
# login_attempt = 25 : sur un leurre personne de légitime ne se connecte, donc une force brute
# SOUTENUE (>= 30 événements en 5 min : 25 + 25) doit atteindre « high » et être contenue.
# Une rafale modérée (10-29 événements : 25 + 20 = 45) reste « medium ».
ACTION_POINTS = {"scan": 5, "connect": 8, "login_attempt": 25, "command": 30}
WINDOW = timedelta(minutes=5)
REPEAT_TIERS = [(30, 25), (10, 20), (5, 12), (3, 6)]   # (nb événements, points)
DIVERSITY_POINTS = {1: 0, 2: 10}                        # 3 leurres ou plus : 20
DIVERSITY_MAX = 20
PATTERN_POINTS = 12
CONTENT_MAX = 25
LEVEL_HIGH = 50   # une chaîne téléchargement + chmod + lecture de fichiers doit être « high »
LEVEL_MEDIUM = 30

# Une famille = UNE technique ATT&CK (voir attack.py) : on ne les regroupe pas, sinon on
# attribuerait à un attaquant une technique qu'il n'a pas tentée.
# Une famille = un point. Répéter 100 fois "wget" ne compte qu'une fois :
# on mesure la variété des intentions, pas le volume.
PATTERNS = {
    "téléchargement de charge": re.compile(r"\b(wget|curl|tftp|ftpget)\b", re.I),
    "modification de permissions": re.compile(r"\b(chmod|chown)\b", re.I),
    "shell distant": re.compile(r"/bin/(ba)?sh\b|bash\s+-i|/dev/tcp|\bnc\s+-", re.I),
    "lecture de /etc/passwd ou shadow": re.compile(r"/etc/(passwd|shadow)", re.I),
    "lecture de clés privées SSH": re.compile(r"id_rsa|\.ssh/", re.I),
    "cryptomineur": re.compile(r"xmrig|stratum\+tcp|minerd", re.I),
    "injection web": re.compile(r"union\s+select|<script|\.\./\.\./|\bor\s+1\s*=\s*1", re.I),
}


@dataclass
class ScoreResult:
    score: int
    level: str
    reasons: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)   # IDs MITRE ATT&CK tentés (n'influence PAS le score)


def level_for(score: int) -> str:
    return "high" if score >= LEVEL_HIGH else "medium" if score >= LEVEL_MEDIUM else "low"


def _aware(dt: datetime) -> datetime:
    # SQLite oublie le fuseau horaire : on le rétablit pour pouvoir comparer.
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def score_events(events) -> ScoreResult:
    """`events` : objets ayant .action, .payload, .decoy_id, .ts"""
    events = list(events)
    if not events:
        return ScoreResult(0, "low", [])

    reasons: list[str] = []
    total = 0

    # 1. Gravité : on retient l'action la plus grave jamais vue.
    worst = max(events, key=lambda e: ACTION_POINTS.get(e.action, 0)).action
    pts = ACTION_POINTS.get(worst, 0)
    total += pts
    reasons.append(f"action la plus grave : {worst} (+{pts})")

    # 2. Répétition : combien d'événements dans les 5 minutes avant le dernier ?
    last = max(_aware(e.ts) for e in events)
    recent = sum(1 for e in events if last - _aware(e.ts) <= WINDOW)
    pts = next((p for n, p in REPEAT_TIERS if recent >= n), 0)
    if pts:
        total += pts
        reasons.append(f"{recent} événements en 5 min (+{pts})")

    # 3. Diversité : combien de leurres différents ?
    decoys = len({e.decoy_id for e in events})
    pts = DIVERSITY_MAX if decoys >= 3 else DIVERSITY_POINTS.get(decoys, 0)
    if pts:
        total += pts
        reasons.append(f"{decoys} leurres touchés (+{pts})")

    # 4. Contenu : combien de familles de comportements suspects ?
    text = "\n".join(e.payload or "" for e in events)
    hits = [name for name, rx in PATTERNS.items() if rx.search(text)]
    pts = min(CONTENT_MAX, PATTERN_POINTS * len(hits))
    if pts:
        total += pts
        reasons.append(f"contenu suspect : {', '.join(hits)} (+{pts})")

    total = min(100, total)
    techniques = techniques_for({e.action for e in events}, hits)
    return ScoreResult(total, level_for(total), reasons, techniques)

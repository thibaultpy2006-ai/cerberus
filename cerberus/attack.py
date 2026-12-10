"""Correspondance entre ce que Cerberus observe et les techniques MITRE ATT&CK.

Pourquoi : un analyste SOC pense en techniques ATT&CK, pas en « famille de mots-clés ».
« T1110 Brute Force » est compris par tout le monde ; « login_attempt x30 » non.

Limite à connaître : un leurre voit des TENTATIVES (ce qu'un attaquant essaie de faire),
pas des techniques réussies. On écrit donc « technique tentée », jamais « compromission ».
La correspondance est une heuristique : un mot-clé (chmod) ne prouve pas à lui seul une technique.

Les identifiants ont été vérifiés sur attack.mitre.org le 2026-11-23. ATT&CK évolue
(ex. T1496 a été scindée en sous-techniques) : revérifier à chaque nouvelle version.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str

    @property
    def url(self) -> str:
        # T1003.008 -> https://attack.mitre.org/techniques/T1003/008/
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


TECHNIQUES: dict[str, Technique] = {t.id: t for t in (
    Technique("T1046", "Network Service Discovery", "Discovery"),
    Technique("T1110", "Brute Force", "Credential Access"),
    Technique("T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution"),
    Technique("T1105", "Ingress Tool Transfer", "Command and Control"),
    Technique("T1222.002", "File and Directory Permissions Modification: Linux and Mac Permissions", "Defense Evasion"),
    Technique("T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow", "Credential Access"),
    Technique("T1552.004", "Unsecured Credentials: Private Keys", "Credential Access"),
    Technique("T1496.001", "Resource Hijacking: Compute Hijacking", "Impact"),
    Technique("T1190", "Exploit Public-Facing Application", "Initial Access"),
)}

# Action observée -> techniques tentées ("connect" seul n'est pas une technique).
ACTION_TECHNIQUES: dict[str, list[str]] = {
    "scan": ["T1046"],
    "login_attempt": ["T1110"],
    "command": ["T1059.004"],
}

# Famille de contenu suspect (clés = celles de scoring.PATTERNS, vérifié par un test).
PATTERN_TECHNIQUES: dict[str, list[str]] = {
    "téléchargement de charge": ["T1105"],
    "modification de permissions": ["T1222.002"],
    "shell distant": ["T1059.004"],
    "lecture de /etc/passwd ou shadow": ["T1003.008"],
    "lecture de clés privées SSH": ["T1552.004"],
    "cryptomineur": ["T1496.001"],
    "injection web": ["T1190"],
}


def techniques_for(actions, families) -> list[str]:
    ids: set[str] = set()
    for a in actions:
        ids.update(ACTION_TECHNIQUES.get(a, []))
    for f in families:
        ids.update(PATTERN_TECHNIQUES.get(f, []))
    return sorted(ids)

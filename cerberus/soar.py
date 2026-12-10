"""Module 3 : moteur de réponse (SOAR).

Principe : bloquer une IP est une action dangereuse (on peut se couper soi-même
ou couper un client). Le moteur est donc construit autour de garde-fous :

  1. SIMULATION par défaut : on journalise « j'aurais bloqué X », sans toucher au pare-feu.
  2. LISTE BLANCHE : une IP protégée n'est jamais bloquée, même avec un score de 100.
  3. BLOCAGE TEMPORAIRE : expiration automatique (et gérée par le noyau en mode réel).
  4. SEUIL : on ne bloque qu'à partir du niveau « high ».
  5. MODE RÉEL explicite : variable d'environnement + liste blanche obligatoire.
"""
import ipaddress
import logging
import subprocess
from collections import namedtuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Mapping

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import BlockedIP, Incident, utcnow

log = logging.getLogger("cerberus.soar")

DEFAULT_THRESHOLD = 50
DEFAULT_TTL = timedelta(hours=1)
LOOPBACK = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))


def normalize_ip(value: str):
    """Parse une IP ; ramène l'IPv6 « mappée » (::ffff:1.2.3.4) à l'IPv4 correspondante.

    Sans ça, ::ffff:10.0.0.1 passerait à travers une liste blanche qui protège 10.0.0.1.
    """
    ip = ipaddress.ip_address(value)
    if ip.version == 6 and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def parse_whitelist(raw: str = "") -> tuple:
    """'10.0.0.0/8, 192.168.1.1' -> réseaux. Le loopback est TOUJOURS protégé."""
    nets = list(LOOPBACK)
    for part in raw.split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return tuple(nets)


@dataclass
class SoarConfig:
    threshold: int = DEFAULT_THRESHOLD
    ttl: timedelta = DEFAULT_TTL
    whitelist: tuple = LOOPBACK


@dataclass
class Decision:
    action: str          # none | blocked | already_blocked | whitelisted | error
    detail: str = ""


# --- Pare-feux ---------------------------------------------------------------

class SimulatedFirewall:
    """Ne touche à rien : enregistre ce qu'il AURAIT fait."""
    simulated = True

    def __init__(self):
        self.calls: list[tuple] = []

    def block(self, ip: str, ttl_seconds: int) -> None:
        log.warning("[SIMULATION] j'aurais bloqué %s pour %ss", ip, ttl_seconds)
        self.calls.append(("block", ip, ttl_seconds))

    def unblock(self, ip: str) -> None:
        log.warning("[SIMULATION] j'aurais débloqué %s", ip)
        self.calls.append(("unblock", ip))


Result = namedtuple("Result", "returncode stderr")


def _run_command(args: list[str], stdin: str | None = None) -> Result:
    # Liste d'arguments, JAMAIS de shell : rien de ce qui vient d'un attaquant
    # ne peut devenir une commande.
    p = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=10, check=False)
    return Result(p.returncode, p.stderr)


class NftablesFirewall:
    """Vrai blocage via nftables. Le noyau supprime lui-même l'entrée à l'échéance."""
    simulated = False
    TABLE = "cerberus"

    RULESET = """table inet cerberus {
  set blocked4 { type ipv4_addr; flags timeout; }
  set blocked6 { type ipv6_addr; flags timeout; }
  chain input {
    type filter hook input priority -10; policy accept;
    ip saddr @blocked4 drop
    ip6 saddr @blocked6 drop
  }
}
"""

    def __init__(self, runner=_run_command):
        self._run = runner

    def _must(self, args, stdin=None):
        r = self._run(args, stdin)
        if r.returncode != 0:
            raise RuntimeError(f"nft a échoué ({r.returncode}) : {r.stderr.strip()}")

    def setup(self) -> None:
        """Crée la table si elle n'existe pas (on ne l'écrase pas : on garderait des blocages orphelins)."""
        if self._run(["nft", "list", "table", "inet", self.TABLE], None).returncode != 0:
            self._must(["nft", "-f", "-"], self.RULESET)

    def _set_for(self, ip) -> str:
        return "blocked4" if ip.version == 4 else "blocked6"

    def block(self, ip: str, ttl_seconds: int) -> None:
        addr = normalize_ip(ip)   # lève ValueError si ce n'est pas une IP : rien n'est exécuté
        self._must(["nft", "add", "element", "inet", self.TABLE, self._set_for(addr),
                    "{", str(addr), "timeout", f"{int(ttl_seconds)}s", "}"])

    def unblock(self, ip: str) -> None:
        addr = normalize_ip(ip)
        setname = self._set_for(addr)
        # Le noyau supprime l'entrée tout seul à l'échéance : si elle n'existe plus, c'est un
        # succès (objectif atteint), pas une erreur. Sinon le déblocage serait réessayé à l'infini.
        if self._run(["nft", "get", "element", "inet", self.TABLE, setname, "{", str(addr), "}"], None).returncode != 0:
            return
        self._must(["nft", "delete", "element", "inet", self.TABLE, setname, "{", str(addr), "}"])


# --- Moteur ------------------------------------------------------------------

def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class SoarEngine:
    def __init__(self, firewall, config: SoarConfig | None = None):
        self.firewall = firewall
        self.config = config or SoarConfig()

    def is_whitelisted(self, ip_str: str) -> bool:
        ip = normalize_ip(ip_str)
        return any(ip in net for net in self.config.whitelist)

    def evaluate(self, s: Session, inc: Incident, now: datetime | None = None) -> Decision:
        """Décide quoi faire d'un incident, dans l'ordre des garde-fous."""
        now = now or utcnow()
        if inc.score < self.config.threshold:
            return Decision("none")
        ip = str(normalize_ip(inc.src_ip))
        if self.is_whitelisted(ip):
            log.warning("IP protégée %s (score %s) : aucun blocage", ip, inc.score)
            return Decision("whitelisted", f"{ip} est en liste blanche")
        if s.scalar(select(BlockedIP).where(BlockedIP.ip == ip, BlockedIP.active.is_(True))):
            return Decision("already_blocked")

        ttl = self.config.ttl
        try:
            self.firewall.block(ip, int(ttl.total_seconds()))
        except Exception as exc:  # pare-feu en panne : on n'écrit PAS « bloqué » à tort
            log.exception("échec du blocage de %s", ip)
            return Decision("error", str(exc))

        s.add(BlockedIP(ip=ip, incident_id=inc.id, reason=f"score {inc.score}"[:255],
                        simulated=self.firewall.simulated, blocked_at=now, expires_at=now + ttl))
        inc.status = "contained"
        try:
            s.commit()
        except IntegrityError:   # une requête simultanée l'a bloquée juste avant : tout va bien
            s.rollback()
            return Decision("already_blocked")
        return Decision("blocked", f"{ip} bloquée jusqu'à {now + ttl:%H:%M}")

    def _lift(self, s: Session, b: BlockedIP) -> bool:
        try:
            self.firewall.unblock(b.ip)
        except Exception:
            log.exception("échec du déblocage de %s (on réessaiera)", b.ip)
            return False
        b.active = False
        inc = s.get(Incident, b.incident_id) if b.incident_id else None
        if inc is not None and inc.status == "contained":
            # Clôturé : si l'attaquant revient, il repart d'un incident neuf.
            inc.status = "closed"
        s.commit()
        return True

    def expire(self, s: Session, now: datetime | None = None) -> int:
        """Lève les blocages arrivés à échéance. Retourne le nombre levé."""
        now = now or utcnow()
        due = [b for b in s.scalars(select(BlockedIP).where(BlockedIP.active.is_(True)))
               if b.expires_at is not None and _aware(b.expires_at) <= now]
        return sum(self._lift(s, b) for b in due)

    def release(self, s: Session, blocked_id: int) -> str:
        """Levée manuelle par l'analyste. -> 'released' | 'not_found' | 'inactive' | 'error'"""
        b = s.get(BlockedIP, blocked_id)
        if b is None:
            return "not_found"
        if not b.active:
            return "inactive"
        return "released" if self._lift(s, b) else "error"


def build_engine_from_env(env: Mapping[str, str]) -> SoarEngine:
    mode = env.get("CERBERUS_MODE", "simulate")
    raw_wl = env.get("CERBERUS_WHITELIST", "")
    config = SoarConfig(
        threshold=int(env.get("CERBERUS_THRESHOLD", DEFAULT_THRESHOLD)),
        ttl=timedelta(seconds=int(env.get("CERBERUS_BLOCK_TTL", int(DEFAULT_TTL.total_seconds())))),
        whitelist=parse_whitelist(raw_wl),
    )
    if mode == "simulate":
        return SoarEngine(SimulatedFirewall(), config)
    if mode == "enforce":
        if not raw_wl.strip():
            raise ValueError("CERBERUS_MODE=enforce exige CERBERUS_WHITELIST (ton IP, ta passerelle, "
                             "tes clients) : on ne bloque pas sans savoir qui protéger")
        fw = NftablesFirewall()
        fw.setup()
        return SoarEngine(fw, config)
    raise ValueError(f"CERBERUS_MODE inconnu : {mode!r} (simulate | enforce)")

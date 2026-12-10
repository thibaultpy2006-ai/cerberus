"""Logique métier de l'ingestion (sans rien savoir de HTTP)."""
import json

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import scoring
from .models import Decoy, Event, Incident, utcnow
from .schemas import EventIn


# On ne rescore que sur les N derniers événements : borne le coût, même si
# un attaquant nous envoie des millions de paquets.
SCORING_HISTORY = 500


class UnknownDecoy(Exception):
    pass


def _open_incident(s: Session, ip: str) -> Incident | None:
    return s.scalar(select(Incident).where(Incident.src_ip == ip, Incident.status != "closed"))


def get_or_create_open_incident(s: Session, ip: str) -> Incident:
    """Retourne l'incident ouvert de cette IP, ou le crée.

    Cas de course : deux requêtes simultanées pour une nouvelle IP font
    toutes les deux « je n'en trouve pas, je crée ». L'index unique en base
    en refuse une (IntegrityError) ; elle n'a alors qu'à relire celui que
    l'autre a créé. Le doublon est impossible, quel que soit le timing.
    """
    inc = _open_incident(s, ip)
    if inc is not None:
        return inc
    now = utcnow()
    inc = Incident(src_ip=ip, first_seen=now, last_seen=now)
    s.add(inc)
    try:
        s.flush()
    except IntegrityError:
        s.rollback()
        inc = _open_incident(s, ip)
        if inc is None:  # fermé entre-temps : cas rarissime, on le dit plutôt que de planter
            raise
    return inc


def ingest(s: Session, data: EventIn) -> tuple[Event, Incident]:
    decoy = s.scalar(select(Decoy).where(Decoy.name == data.decoy))
    if decoy is None:
        raise UnknownDecoy(data.decoy)

    inc = get_or_create_open_incident(s, data.src_ip)
    ev = Event(decoy_id=decoy.id, incident_id=inc.id, src_ip=data.src_ip,
               src_port=data.src_port, action=data.action, payload=data.payload)
    s.add(ev)
    # Incrément fait PAR LA BASE (event_count = event_count + 1) et non en Python :
    # deux événements simultanés ne s'écrasent pas mutuellement.
    s.execute(update(Incident).where(Incident.id == inc.id)
              .values(event_count=Incident.event_count + 1, last_seen=utcnow()))
    s.flush()
    rescore(s, inc)
    s.commit()
    s.refresh(inc)
    return ev, inc


def rescore(s: Session, inc: Incident) -> scoring.ScoreResult:
    recent = s.scalars(select(Event).where(Event.incident_id == inc.id)
                       .order_by(Event.id.desc()).limit(SCORING_HISTORY)).all()
    result = scoring.score_events(recent)
    s.execute(update(Incident).where(Incident.id == inc.id)
              .values(score=result.score, score_detail=json.dumps(result.reasons, ensure_ascii=False),
                      techniques=json.dumps(result.techniques)))
    return result

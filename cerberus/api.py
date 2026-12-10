"""API HTTP de Cerberus (modules 1 à 3 : ingestion, scoring, réponse)."""
import hmac
import json

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from . import attack, scoring, service
from .db import Base
from .models import BlockedIP, Decoy, Incident
from .schemas import BlockedOut, DecoyIn, DecoyOut, EventIn, EventOut, IncidentOut, TechniqueOut
from .soar import SimulatedFirewall, SoarConfig, SoarEngine


def _techniques(raw: str) -> list[TechniqueOut]:
    ids = json.loads(raw or "[]")
    # Un ID retiré de la table plus tard est ignoré plutôt que de faire planter l'API.
    return [TechniqueOut(id=t.id, name=t.name, tactic=t.tactic, url=t.url)
            for t in (attack.TECHNIQUES.get(i) for i in ids) if t is not None]


def create_app(session_factory, engine, api_key: str, soar: SoarEngine | None = None) -> FastAPI:
    if not api_key or len(api_key) < 16:
        # On refuse de démarrer sans vraie clé : une API ouverte laisserait
        # n'importe qui injecter de faux incidents (et faire bloquer des IP).
        raise ValueError("api_key obligatoire (16 caractères minimum)")

    Base.metadata.create_all(engine)
    app = FastAPI(title="Cerberus", version="2.0")
    app.state.sessions = session_factory
    # Sans moteur fourni : SIMULATION. Le mode réel doit être demandé explicitement.
    soar = soar or SoarEngine(SimulatedFirewall(), SoarConfig())

    def get_session(request: Request):
        s = request.app.state.sessions()
        try:
            yield s
        finally:
            s.close()

    def require_key(x_api_key: str = Header(default="")):
        # compare_digest : comparaison en temps constant (évite de deviner la clé
        # caractère par caractère en mesurant le temps de réponse).
        if not hmac.compare_digest(x_api_key.encode(), api_key.encode()):
            raise HTTPException(status_code=401, detail="clé d'API invalide")

    @app.get("/health")
    def health():
        return {"status": "ok", "mode": "simulate" if soar.firewall.simulated else "enforce"}

    @app.post("/decoys", response_model=DecoyOut, status_code=201, dependencies=[Depends(require_key)])
    def register_decoy(body: DecoyIn, s=Depends(get_session)):
        d = Decoy(**body.model_dump())
        s.add(d)
        try:
            s.commit()
        except IntegrityError:
            s.rollback()
            raise HTTPException(status_code=409, detail="un leurre porte déjà ce nom")
        return DecoyOut(id=d.id, **body.model_dump())

    @app.post("/events", response_model=EventOut, status_code=201, dependencies=[Depends(require_key)])
    def post_event(body: EventIn, s=Depends(get_session)):
        soar.expire(s)   # on profite de chaque événement pour lever les blocages échus
        try:
            ev, inc = service.ingest(s, body)
        except service.UnknownDecoy:
            raise HTTPException(status_code=404, detail="leurre inconnu")
        decision = soar.evaluate(s, inc)
        return EventOut(event_id=ev.id, incident_id=inc.id, incident_event_count=inc.event_count,
                        incident_score=inc.score, incident_level=scoring.level_for(inc.score),
                        soar_action=decision.action)

    @app.get("/incidents", response_model=list[IncidentOut], dependencies=[Depends(require_key)])
    def list_incidents(limit: int = 100, s=Depends(get_session)):
        limit = max(1, min(limit, 500))
        rows = s.scalars(select(Incident).order_by(Incident.last_seen.desc()).limit(limit))
        return [IncidentOut(id=i.id, src_ip=i.src_ip, event_count=i.event_count, score=i.score,
                            level=scoring.level_for(i.score), reasons=json.loads(i.score_detail or "[]"),
                            techniques=_techniques(i.techniques), status=i.status) for i in rows]

    @app.get("/blocked", response_model=list[BlockedOut], dependencies=[Depends(require_key)])
    def list_blocked(active_only: bool = True, s=Depends(get_session)):
        soar.expire(s)
        q = select(BlockedIP).order_by(BlockedIP.id.desc()).limit(500)
        if active_only:
            q = q.where(BlockedIP.active.is_(True))
        return list(s.scalars(q))

    @app.post("/blocked/{blocked_id}/release", dependencies=[Depends(require_key)])
    def release(blocked_id: int, s=Depends(get_session)):
        outcome = soar.release(s, blocked_id)
        if outcome == "not_found":
            raise HTTPException(status_code=404, detail="blocage inconnu")
        if outcome == "inactive":
            raise HTTPException(status_code=409, detail="blocage déjà levé")
        if outcome == "error":
            raise HTTPException(status_code=502, detail="le pare-feu n'a pas pu lever le blocage")
        return {"status": "released"}

    return app

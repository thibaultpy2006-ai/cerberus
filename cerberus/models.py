"""Les 4 tables de Cerberus.

Idée centrale : un leurre ne reçoit JAMAIS de trafic légitime.
Donc chaque interaction est un signal. On garde deux niveaux :
  - Event    : chaque interaction brute (ce qui s'est passé)
  - Incident : l'agrégat par adresse IP (qui est-ce, à quel point c'est grave)
"""
from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Decoy(Base):
    """Un leurre déployé : faux service qui écoute sur un port."""
    __tablename__ = "decoys"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    kind: Mapped[str] = mapped_column(String(16))   # ssh | http | ftp
    port: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    events: Mapped[list["Event"]] = relationship(back_populates="decoy")


class Incident(Base):
    """Une IP qui a touché au moins un leurre. Une ligne par IP active."""
    __tablename__ = "incidents"
    # Garde-fou en base : au plus UN incident non clos par IP.
    # Si deux événements de la même IP arrivent en même temps, la base
    # refuse le doublon au lieu de le laisser passer.
    __table_args__ = (
        Index("uq_open_incident_per_ip", "src_ip", unique=True,
              sqlite_where=text("status != 'closed'"),
              postgresql_where=text("status != 'closed'")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    src_ip: Mapped[str] = mapped_column(String(45), index=True)  # 45 = IPv6 max
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    score: Mapped[int] = mapped_column(Integer, default=0)        # 0-100, rempli au module 2
    status: Mapped[str] = mapped_column(String(16), default="open")  # open | contained | closed
    score_detail: Mapped[str] = mapped_column(Text, default="[]")    # JSON : les raisons du score
    techniques: Mapped[str] = mapped_column(Text, default="[]")      # JSON : IDs MITRE ATT&CK tentés

    events: Mapped[list["Event"]] = relationship(back_populates="incident")


class Event(Base):
    """Une interaction brute avec un leurre (une connexion, une tentative de login...)."""
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(primary_key=True)
    decoy_id: Mapped[int] = mapped_column(ForeignKey("decoys.id"))
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"))
    src_ip: Mapped[str] = mapped_column(String(45), index=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    action: Mapped[str] = mapped_column(String(32))               # connect | login_attempt | command | scan
    payload: Mapped[str] = mapped_column(Text, default="")        # ce que l'attaquant a envoyé
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    decoy: Mapped[Decoy] = relationship(back_populates="events")
    incident: Mapped[Incident] = relationship(back_populates="events")


class BlockedIP(Base):
    """Une IP bloquée par le moteur SOAR (réellement ou en simulation)."""
    __tablename__ = "blocked_ips"
    __table_args__ = (
        Index("uq_active_block_per_ip", "ip", unique=True,
              sqlite_where=text("active = 1"), postgresql_where=text("active")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(String(45), index=True)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True)
    reason: Mapped[str] = mapped_column(String(255), default="")
    simulated: Mapped[bool] = mapped_column(Boolean, default=True)  # True = on a seulement journalisé
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    blocked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

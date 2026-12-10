"""Forme des données qui entrent et sortent de l'API.

Règle d'or : tout ce qui vient d'un leurre est NON FIABLE. Un attaquant
contrôle le contenu des paquets, donc on valide et on borne tout ici.
"""
import ipaddress
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

MAX_PAYLOAD = 4096  # on tronque : un attaquant ne doit pas remplir notre disque

Action = Literal["connect", "login_attempt", "command", "scan"]
DecoyKind = Literal["ssh", "http", "ftp"]


class EventIn(BaseModel):
    decoy: str = Field(min_length=1, max_length=64)
    src_ip: str
    src_port: int | None = Field(default=None, ge=1, le=65535)
    action: Action
    payload: str = ""

    @field_validator("src_ip")
    @classmethod
    def valid_ip(cls, v: str) -> str:
        # Lève une erreur si ce n'est pas une IP, et normalise l'écriture
        # (ex. IPv6 "2001:DB8:0:0::1" -> "2001:db8::1") pour ne pas créer
        # deux incidents pour la même adresse écrite de deux façons.
        ip = ipaddress.ip_address(v)
        if ip.version == 6 and ip.ipv4_mapped:   # ::ffff:1.2.3.4 == 1.2.3.4
            ip = ip.ipv4_mapped
        return str(ip)

    @field_validator("payload")
    @classmethod
    def cap_payload(cls, v: str) -> str:
        return v[:MAX_PAYLOAD]


class EventOut(BaseModel):
    event_id: int
    incident_id: int
    incident_event_count: int
    incident_score: int
    incident_level: str
    soar_action: str


class DecoyIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    kind: DecoyKind
    port: int = Field(ge=1, le=65535)


class DecoyOut(DecoyIn):
    id: int


class TechniqueOut(BaseModel):
    id: str
    name: str
    tactic: str
    url: str


class IncidentOut(BaseModel):
    id: int
    src_ip: str
    event_count: int
    score: int
    level: str
    reasons: list[str]
    techniques: list[TechniqueOut]
    status: str


class BlockedOut(BaseModel):
    id: int
    ip: str
    incident_id: int | None
    reason: str
    simulated: bool
    active: bool
    expires_at: datetime | None

    model_config = {"from_attributes": True}

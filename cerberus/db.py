"""Connexion à la base. SQLite en local, remplaçable sans toucher au reste."""
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool


class Base(DeclarativeBase):
    """Classe mère de tous les modèles (tables)."""


def make_engine(url: str = "sqlite:///cerberus.db"):
    # check_same_thread=False : FastAPI traite les requêtes dans plusieurs threads.
    if url.startswith("sqlite"):
        kwargs = {"connect_args": {"check_same_thread": False}}
        if url in ("sqlite://", "sqlite:///:memory:"):
            # Base en mémoire : une seule connexion partagée, sinon chaque
            # connexion verrait sa propre base vide (utile pour les tests).
            # ATTENTION : une seule connexion partagée => à n'utiliser qu'en test
            # SANS concurrence. Pour tester des requêtes simultanées : base fichier.
            kwargs["poolclass"] = StaticPool
        return create_engine(url, **kwargs)
    return create_engine(url)


def make_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)

"""Point d'entrée.

  CERBERUS_API_KEY=...            (obligatoire, 16 caractères minimum)
  CERBERUS_MODE=simulate|enforce  (défaut : simulate)
  CERBERUS_WHITELIST=ip,réseaux   (obligatoire en enforce)
  CERBERUS_THRESHOLD, CERBERUS_BLOCK_TTL (secondes), CERBERUS_DB

Lancer :  uvicorn cerberus.main:app
"""
import os

from .api import create_app
from .db import make_engine, make_session_factory
from .soar import build_engine_from_env

_engine = make_engine(os.environ.get("CERBERUS_DB", "sqlite:///cerberus.db"))
app = create_app(make_session_factory(_engine), _engine,
                 os.environ.get("CERBERUS_API_KEY", ""), soar=build_engine_from_env(os.environ))

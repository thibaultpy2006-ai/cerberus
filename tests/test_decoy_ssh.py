import asyncio

import asyncssh
import httpx
import pytest
from fastapi import FastAPI

from cerberus.api import create_app
from cerberus.db import make_engine, make_session_factory
from cerberus.decoy_ssh import MAX_TRIES, DecoySSHServer, Reporter, serve
from cerberus.models import BlockedIP, Incident

KEY = "cle-de-test-0123456789"


class Recorder:
    """Faux Reporter : garde les événements au lieu de les envoyer."""
    def __init__(self): self.events = []
    async def send(self, ip, port, action, payload=""): self.events.append((action, payload))
    def fire(self, *a): self.events.append((a[2], ""))
    async def drain(self): pass


async def _attempt(port, user, pw):
    with pytest.raises((asyncssh.PermissionDenied, asyncssh.ConnectionLost, asyncssh.DisconnectError)):
        await asyncssh.connect("127.0.0.1", port, username=user, password=pw, known_hosts=None)


def test_login_is_always_refused_and_credentials_are_captured(tmp_path):
    async def run():
        rec = Recorder()
        server = await serve(rec, "127.0.0.1", 0, str(tmp_path / "hk"))
        port = server.sockets[0].getsockname()[1]
        await _attempt(port, "root", "123456")
        await _attempt(port, "admin", "admin")
        server.close(); await server.wait_closed()
        return rec.events
    ev = asyncio.run(run())
    assert ("login_attempt", "root:123456") in ev and ("login_attempt", "admin:admin") in ev
    assert sum(1 for a, _ in ev if a == "connect") == 2


def test_no_shell_even_with_any_password(tmp_path):
    # Quelle que soit la combinaison, la connexion n'aboutit JAMAIS.
    async def run():
        server = await serve(Recorder(), "127.0.0.1", 0, str(tmp_path / "hk"))
        port = server.sockets[0].getsockname()[1]
        for pw in ("", "root", "toor", "password", "' OR 1=1 --"):
            await _attempt(port, "root", pw)
        server.close(); await server.wait_closed()
    asyncio.run(run())


def test_connection_closed_after_max_tries():
    class FakeConn:
        closed = False
        def close(self): self.closed = True
    async def run():
        s = DecoySSHServer(Recorder()); s._conn = FakeConn(); s._ip = "203.0.113.7"
        results = [await s.validate_password("root", f"pw{i}") for i in range(MAX_TRIES)]
        return results, s._conn.closed
    results, closed = asyncio.run(run())
    assert results == [False] * MAX_TRIES and closed is True


def test_decoy_survives_unreachable_api(tmp_path):
    async def run():
        # port 9 : personne n'écoute -> l'envoi échoue, le leurre ne doit pas planter
        async with httpx.AsyncClient(base_url="http://127.0.0.1:9", timeout=0.5) as client:
            rep = Reporter(client, "ssh-1")
            await rep.send("203.0.113.7", 1234, "connect")
            rep.fire("203.0.113.7", 1234, "connect"); await rep.drain()
    asyncio.run(run())   # pas d'exception = succès


def test_end_to_end_decoy_to_api_to_score(tmp_path):
    """Leurre réel -> API réelle (en mémoire) -> incident scoré. Les IP locales sont protégées."""
    # Base FICHIER : la base en mémoire n'a qu'une connexion partagée, inutilisable en concurrence.
    engine = make_engine(f"sqlite:///{tmp_path}/e2e.db"); sf = make_session_factory(engine)
    app: FastAPI = create_app(sf, engine, KEY)

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api",
                                     headers={"X-API-Key": KEY}) as client:
            assert (await client.post("/decoys", json={"name": "ssh-1", "kind": "ssh", "port": 2222})).status_code == 201
            rep = Reporter(client, "ssh-1")
            server = await serve(rep, "127.0.0.1", 0, str(tmp_path / "hk"))
            port = server.sockets[0].getsockname()[1]
            for i in range(4):
                await _attempt(port, "root", f"pw{i}")
            await rep.drain()
            server.close(); await server.wait_closed()
            return (await client.get("/incidents")).json()
    incidents = asyncio.run(run())
    assert len(incidents) == 1 and incidents[0]["src_ip"] == "127.0.0.1"
    assert incidents[0]["event_count"] == 8                 # 4 connexions + 4 tentatives
    assert incidents[0]["score"] >= 20 + 12                 # login_attempt + >= 5 événements en 5 min
    s = sf()
    assert s.query(BlockedIP).count() == 0                  # 127.0.0.1 : liste blanche, jamais bloquée

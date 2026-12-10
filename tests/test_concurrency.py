"""Régression : des requêtes simultanées pour une IP nouvelle ne doivent ni perdre d'événement,
ni créer de doublon d'incident (garanti par l'index unique + l'incrément fait par la base)."""
import asyncio

import httpx

from cerberus.api import create_app
from cerberus.db import make_engine, make_session_factory
from cerberus.models import Event, Incident

KEY = "cle-de-test-0123456789"


def test_parallel_events_for_new_ip_lose_nothing(tmp_path):
    async def trial(n):
        engine = make_engine(f"sqlite:///{tmp_path}/c{n}.db"); sf = make_session_factory(engine)
        app = create_app(sf, engine, KEY)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://a",
                                     headers={"X-API-Key": KEY}) as c:
            await c.post("/decoys", json={"name": "d", "kind": "ssh", "port": 22})
            body = {"decoy": "d", "src_ip": "203.0.113.9", "action": "connect"}
            rs = await asyncio.gather(*[c.post("/events", json=body) for _ in range(8)])
        s = sf()
        return [r.status_code for r in rs], s.query(Event).count(), [i.event_count for i in s.query(Incident)]

    async def run():
        return [await trial(n) for n in range(10)]
    for codes, events, counts in asyncio.run(run()):
        assert codes == [201] * 8 and events == 8 and counts == [8]

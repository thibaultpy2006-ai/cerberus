from cerberus.db import Base, make_engine, make_session_factory
from cerberus.models import BlockedIP, Decoy, Event, Incident


def make_db():
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
    return make_session_factory(engine)()


def test_event_links_decoy_and_incident():
    s = make_db()
    d = Decoy(name="ssh-1", kind="ssh", port=2222)
    i = Incident(src_ip="203.0.113.7", event_count=1)
    s.add_all([d, i]); s.flush()
    s.add(Event(decoy_id=d.id, incident_id=i.id, src_ip="203.0.113.7", action="connect"))
    s.commit()
    assert len(s.get(Incident, i.id).events) == 1
    assert s.get(Decoy, d.id).events[0].action == "connect"


def test_blocked_ip_defaults_to_simulation():
    s = make_db()
    b = BlockedIP(ip="203.0.113.7", reason="test")
    s.add(b); s.commit()
    assert b.simulated is True and b.active is True

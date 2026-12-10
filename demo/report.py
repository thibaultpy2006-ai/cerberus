"""Affiche l'état final vu par l'API de Cerberus (utilisé par enforce_demo.sh)."""
import json
import urllib.request as u

KEY = "demo-key-0123456789abcdef"


def get(path):
    return json.load(u.urlopen(u.Request("http://127.0.0.1:8000" + path, headers={"X-API-Key": KEY})))


for i in get("/incidents"):
    print(f"   incident {i['src_ip']:<11} score={i['score']:<3} {i['level']:<6} "
          f"statut={i['status']:<9} événements={i['event_count']:<3} "
          f"ATT&CK={','.join(t['id'] for t in i['techniques']) or '-'}")
for b in get("/blocked?active_only=false"):
    print(f"   blocage  {b['ip']:<11} simulé={b['simulated']} actif={b['active']}")

"""Module 4 : leurre SSH.

Un faux serveur SSH qui ACCEPTE les connexions mais REFUSE tout login.
Il ne donne jamais de shell : il enregistre seulement ce que l'attaquant essaie
(identifiant + mot de passe) et le transmet à l'API de Cerberus.

Sécurité :
  - écoute sur 127.0.0.1 par défaut ; l'exposer sur le réseau est un choix explicite
  - aucune exécution de commande, aucun fichier, aucun shell : rien à compromettre
  - si l'API est en panne, le leurre continue (il perd des événements, il ne plante pas)
"""
import asyncio
import logging
import os

import asyncssh
import httpx

log = logging.getLogger("cerberus.decoy")

BANNER_VERSION = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"   # ressemble à un vrai serveur Ubuntu
MAX_TRIES = 6                                          # comme MaxAuthTries de sshd


class Reporter:
    """Envoie les événements à l'API de Cerberus."""

    def __init__(self, client: httpx.AsyncClient, decoy_name: str):
        self.client = client
        self.decoy_name = decoy_name
        self._pending: set[asyncio.Task] = set()

    async def send(self, src_ip: str, src_port: int | None, action: str, payload: str = "") -> None:
        body = {"decoy": self.decoy_name, "src_ip": src_ip.split("%")[0],   # retire « %eth0 » des IPv6 locales
                "src_port": src_port, "action": action, "payload": payload}
        try:
            r = await self.client.post("/events", json=body)
            if r.status_code >= 400:
                log.warning("API a refusé l'événement (%s) : %s", r.status_code, r.text[:200])
        except Exception as exc:    # API injoignable : on journalise et on continue
            log.warning("événement perdu (%s) : %s", action, exc)

    def fire(self, *args) -> None:
        """Envoi sans attendre (pour les callbacks synchrones)."""
        task = asyncio.get_running_loop().create_task(self.send(*args))
        self._pending.add(task)            # référence gardée, sinon le ramasse-miettes peut tuer la tâche
        task.add_done_callback(self._pending.discard)

    async def drain(self) -> None:
        if self._pending:
            await asyncio.gather(*list(self._pending), return_exceptions=True)


class DecoySSHServer(asyncssh.SSHServer):
    def __init__(self, reporter: Reporter):
        self.reporter = reporter
        self._conn = None
        self._ip, self._port = "", None
        self._tries = 0

    def connection_made(self, conn):
        peer = conn.get_extra_info("peername") or ("", None)
        self._conn, self._ip, self._port = conn, peer[0], peer[1]
        self.reporter.fire(self._ip, self._port, "connect")

    def begin_auth(self, username):
        return True                      # l'authentification est requise (et échouera toujours)

    def password_auth_supported(self):
        return True

    async def validate_password(self, username, password):
        self._tries += 1
        await self.reporter.send(self._ip, self._port, "login_attempt", f"{username}:{password}")
        if self._tries >= MAX_TRIES and self._conn is not None:
            self._conn.close()
        return False                     # JAMAIS de succès


def load_or_create_host_key(path: str):
    """Clé stable entre redémarrages : une clé qui change à chaque lancement trahit un leurre."""
    if os.path.exists(path):
        return asyncssh.read_private_key(path)
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(path)
    os.chmod(path, 0o600)
    return key


async def serve(reporter: Reporter, host: str = "127.0.0.1", port: int = 2222,
                key_path: str = "decoy_host_key"):
    return await asyncssh.create_server(
        lambda: DecoySSHServer(reporter), host, port,
        server_host_keys=[load_or_create_host_key(key_path)],
        server_version=BANNER_VERSION, login_timeout=20)


async def amain() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    api = os.environ.get("CERBERUS_API_URL", "http://127.0.0.1:8000")
    key = os.environ.get("CERBERUS_API_KEY", "")
    host = os.environ.get("CERBERUS_DECOY_BIND", "127.0.0.1")
    port = int(os.environ.get("CERBERUS_DECOY_PORT", "2222"))
    name = os.environ.get("CERBERUS_DECOY_NAME", "ssh-1")
    if len(key) < 16:
        raise SystemExit("CERBERUS_API_KEY manquante (16 caractères minimum)")
    if host not in ("127.0.0.1", "::1"):
        log.warning("ATTENTION : le leurre écoute sur %s, il est joignable depuis le réseau", host)

    async with httpx.AsyncClient(base_url=api, headers={"X-API-Key": key}, timeout=3.0) as client:
        r = await client.post("/decoys", json={"name": name, "kind": "ssh", "port": port})
        if r.status_code not in (201, 409):      # 409 = déjà enregistré, normal au redémarrage
            raise SystemExit(f"enregistrement du leurre refusé : {r.status_code} {r.text[:200]}")
        server = await serve(Reporter(client, name), host, port)
        log.info("leurre %s à l'écoute sur %s:%s", name, host, port)
        await server.wait_closed()


if __name__ == "__main__":
    asyncio.run(amain())

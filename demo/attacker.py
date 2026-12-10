"""Attaquant de démonstration : force brute SSH contre le leurre, depuis une IP source donnée.

Usage : attacker.py <ip_source> until-blocked | <nombre_de_tentatives>
Une tentative = une connexion SSH avec un mot de passe. Trois issues possibles :
  refusé  : le leurre a répondu et refusé le login (normal)
  silence : aucune réponse, les paquets sont jetés par le pare-feu (= bloqué)
"""
import asyncio
import sys

import asyncssh

TARGET = ("10.99.0.1", 2222)


async def attempt(src: str, i: int) -> str:
    try:
        await asyncio.wait_for(asyncssh.connect(*TARGET, username="root", password=f"pw{i}",
                                                known_hosts=None, local_addr=(src, 0)), 3)
        return "OUVERT"                      # ne doit JAMAIS arriver
    except asyncssh.PermissionDenied:
        return "refusé"
    except (asyncio.TimeoutError, TimeoutError):
        return "silence"
    except (OSError, asyncssh.Error) as exc:
        return f"erreur:{type(exc).__name__}"


async def main(src: str, mode: str) -> None:
    results: list[str] = []
    limit = 80 if mode == "until-blocked" else int(mode)
    for i in range(1, limit + 1):
        results.append(await attempt(src, i))
        if mode == "until-blocked" and results[-2:] == ["silence", "silence"]:
            break
    first_silence = next((n for n, r in enumerate(results, 1) if r == "silence"), None)
    print(f"[{src}] {len(results)} tentatives : {results.count('refusé')} refusées par le leurre, "
          f"{results.count('silence')} sans réponse"
          + (f", premier silence à la tentative n°{first_silence}" if first_silence else "")
          + f"{', OUVERT=' + str(results.count('OUVERT')) if 'OUVERT' in results else ''}")


asyncio.run(main(sys.argv[1], sys.argv[2]))

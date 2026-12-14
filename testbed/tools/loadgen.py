"""Генератор нормальной нагрузки и атак для стенда.

python loadgen.py normal --rps 20 --seconds 300
python loadgen.py bruteforce --seconds 30
python loadgen.py scan --ports 1-1024
python loadgen.py lateral          # запросы из контейнера catalog к payments (запускать внутри catalog)
"""
import argparse
import asyncio
import random
import socket
import time

import httpx

GATEWAY = "http://gateway:8000"
ENDPOINTS = [("GET", "/api/catalog", 0.45), ("POST", "/api/login", 0.15),
             ("GET", "/api/orders", 0.25), ("POST", "/api/orders", 0.15)]


async def normal(rps: float, seconds: float):
    async with httpx.AsyncClient(timeout=5) as c:
        end = time.time() + seconds
        tasks = []
        while time.time() < end:
            m, p, _ = random.choices(ENDPOINTS, weights=[e[2] for e in ENDPOINTS])[0]
            data = {"user": "alice", "password": "secret" if random.random() > 0.05 else "typo"}
            tasks.append(asyncio.create_task(c.request(m, GATEWAY + p, data=data if m == "POST" else None)))
            await asyncio.sleep(random.expovariate(rps))
        await asyncio.gather(*tasks, return_exceptions=True)


async def bruteforce(seconds: float):
    async with httpx.AsyncClient(timeout=5) as c:
        end = time.time() + seconds
        i = 0
        while time.time() < end:
            await c.post(GATEWAY + "/api/login", data={"user": "admin", "password": f"guess{i}"})
            i += 1
            await asyncio.sleep(random.uniform(0.15, 0.45))


def scan(host: str, ports: str):
    lo, hi = map(int, ports.split("-"))
    for port in range(lo, hi + 1):
        s = socket.socket()
        s.settimeout(0.05)
        try:
            s.connect((host, port))
        except OSError:
            pass
        finally:
            s.close()


async def lateral(seconds: float):
    async with httpx.AsyncClient(timeout=5) as c:
        end = time.time() + seconds
        while time.time() < end:
            for target in ("http://payments:8000/internal/transactions/export", "http://users:8000/internal/users/dump"):
                try:
                    await c.get(target)
                except httpx.HTTPError:
                    pass
            await asyncio.sleep(0.3)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["normal", "bruteforce", "scan", "lateral"])
    ap.add_argument("--rps", type=float, default=20)
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--host", default="gateway")
    ap.add_argument("--ports", default="1-1024")
    a = ap.parse_args()
    if a.mode == "normal":
        asyncio.run(normal(a.rps, a.seconds))
    elif a.mode == "bruteforce":
        asyncio.run(bruteforce(a.seconds))
    elif a.mode == "scan":
        scan(a.host, a.ports)
    else:
        asyncio.run(lateral(a.seconds))

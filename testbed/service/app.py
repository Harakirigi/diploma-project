"""Универсальный микросервис стенда: имя, зависимости и задержка задаются переменными окружения.

SERVICE_NAME=orders DOWNSTREAMS=users:8000,payments:8000 LATENCY_MS=12 ERROR_RATE=0.003
POST /chaos?latency_ms=250&seconds=30 — инъекция деградации (для экспериментов).
"""
import asyncio
import os
import random
import time

import httpx
from fastapi import FastAPI, Request, Response

NAME = os.getenv("SERVICE_NAME", "svc")
DOWNSTREAMS = [d for d in os.getenv("DOWNSTREAMS", "").split(",") if d]
LATENCY_MS = float(os.getenv("LATENCY_MS", "5"))
ERROR_RATE = float(os.getenv("ERROR_RATE", "0"))
# маршрутизация шлюза: "api/catalog=catalog:8000;api/login=auth:8000;api/orders=auth:8000,orders:8000"
ROUTES = [(r.split("=")[0], r.split("=")[1].split(",")) for r in os.getenv("ROUTES", "").split(";") if "=" in r]

# LOCAL_ADDRESS: исходящие вызовы с собственного IP сервиса (нужно, когда сервисы
# запущены на одном хосте на разных loopback-адресах, а не в контейнерах)
LOCAL_ADDRESS = os.getenv("LOCAL_ADDRESS") or None

app = FastAPI(title=NAME)
client = httpx.AsyncClient(timeout=5.0, transport=httpx.AsyncHTTPTransport(local_address=LOCAL_ADDRESS))
chaos = {"extra_ms": 0.0, "until": 0.0}


async def work():
    extra = chaos["extra_ms"] if time.time() < chaos["until"] else 0.0
    await asyncio.sleep(random.lognormvariate(0, 0.4) * (LATENCY_MS + extra) / 1000)


@app.post("/chaos")
async def set_chaos(latency_ms: float = 200, seconds: float = 30):
    chaos.update(extra_ms=latency_ms, until=time.time() + seconds)
    return {"service": NAME, "extra_ms": latency_ms, "seconds": seconds}


@app.get("/health")
async def health():
    return {"ok": True}


@app.api_route("/{path:path}", methods=["GET", "POST"])
async def handle(path: str, request: Request):
    if NAME == "auth" and path.startswith("login"):
        body = await request.body()
        await work()
        return Response(status_code=200 if b"password=secret" in body else 401)
    await work()
    status = 200
    if ROUTES:  # API-шлюз: проксируем по префиксу пути
        targets = next((t for prefix, t in ROUTES if path.startswith(prefix)), [])
        body = await request.body()
        sub = path.split("/", 1)[1] if "/" in path else path
        for d in targets:
            try:
                r = await client.request(request.method, f"http://{d}/{sub}", content=body,
                                         headers={"content-type": request.headers.get("content-type", "")})
            except httpx.HTTPError:
                return Response(status_code=504)
            if r.status_code >= 400:
                return Response(status_code=r.status_code if r.status_code < 500 else 502)
        return Response(content=b'{"ok":true}', media_type="application/json")
    for d in DOWNSTREAMS:
        try:
            r = await client.get(f"http://{d}/internal/{NAME}")
            if r.status_code >= 500:
                status = 502
        except httpx.HTTPError:
            status = 504
    await work()
    if random.random() < ERROR_RATE:
        status = 500
    return Response(content=f'{{"service":"{NAME}"}}', status_code=status, media_type="application/json")

"""gRPC-сервис испытательного стенда (grpclib, HTTP/2 без TLS — как внутри кластера).

Один и тот же код играет роль любого сервиса магазина, роль задаётся переменными окружения:

    SERVICE_NAME   frontend | auth | catalog | orders | payments
    LISTEN         ip:port, на котором слушать (например 127.0.2.14:50051)
    LATENCY_MS     базовая задержка обработки
    DOWNSTREAMS    имя=ip:port;имя=ip:port — к кому ходит сервис

Исходящие вызовы идут с собственного адреса сервиса (как у пода со своим IP), каждое
направление — один долгоживущий HTTP/2-канал, запросы мультиплексируются в нём потоками.
Сообщения — сырые байты (кодек без protobuf): анализатору важен транспорт, а не схема.

Методы:
    /shop.Frontend/Checkout  -> Auth/Verify, затем Orders/Create (-> Payments/Charge)
    /shop.Frontend/Login     -> Auth/Login  (UNAUTHENTICATED при неверном пароле)
    /shop.Frontend/Browse    -> Catalog/List
    /shop.Payments/Export    — «внутренний» метод, к которому ходить никто не должен
    /shop.Admin/Chaos        — тело "latency_ms,seconds": временно замедлить сервис
    /shop.Admin/Ping         — проверка готовности
"""
from __future__ import annotations

import asyncio
import os
import random
import time

from grpclib.client import Channel, UnaryUnaryMethod
from grpclib.const import Cardinality, Handler, Status
from grpclib.encoding.base import CodecBase
from grpclib.exceptions import GRPCError
from grpclib.server import Server


class RawCodec(CodecBase):
    __content_subtype__ = "proto"

    def encode(self, message, message_type):
        return bytes(message)

    def decode(self, data, message_type):
        return bytes(data)


class BoundChannel(Channel):
    """Канал, который открывает TCP-соединение с заданного локального адреса."""

    def __init__(self, host, port, local_ip, **kw):
        super().__init__(host, port, codec=RawCodec(), **kw)
        self._local_ip = local_ip

    async def _create_connection(self):
        _, protocol = await self._loop.create_connection(
            self._protocol_factory, self._host, self._port, local_addr=(self._local_ip, 0))
        return protocol


class ShopService:
    def __init__(self, name: str, local_ip: str, latency_ms: float, downstreams: dict[str, tuple[str, int]]):
        self.name, self.latency = name, latency_ms / 1000
        self.chaos_until, self.chaos_extra = 0.0, 0.0
        self.ch = {n: BoundChannel(h, p, local_ip) for n, (h, p) in downstreams.items()}
        handlers = {
            "frontend": {"/shop.Frontend/Checkout": self.checkout, "/shop.Frontend/Login": self.login_proxy,
                         "/shop.Frontend/Browse": self.browse},
            "auth": {"/shop.Auth/Verify": self.ok(64), "/shop.Auth/Login": self.login},
            "catalog": {"/shop.Catalog/List": self.ok(2048)},
            "orders": {"/shop.Orders/Create": self.create_order},
            "payments": {"/shop.Payments/Charge": self.ok(128), "/shop.Payments/Export": self.ok(8192)},
        }[name]
        handlers["/shop.Admin/Chaos"] = self.chaos
        handlers["/shop.Admin/Ping"] = self.ok(2)
        self.handlers = handlers

    def __mapping__(self):
        def wrap(fn):
            async def handle(stream):
                req = await stream.recv_message()
                await asyncio.sleep(self._delay())
                await stream.send_message(await fn(req))
            return Handler(handle, Cardinality.UNARY_UNARY, bytes, bytes)
        return {path: wrap(fn) for path, fn in self.handlers.items()}

    def _delay(self) -> float:
        d = self.latency * random.uniform(0.7, 1.3)
        if time.time() < self.chaos_until:
            d += self.chaos_extra * random.uniform(0.8, 1.2)
        return d

    async def call(self, svc: str, method: str, body: bytes) -> bytes:
        try:
            return await UnaryUnaryMethod(self.ch[svc], method, bytes, bytes)(body, timeout=10)
        except GRPCError as e:                          # пробрасываем статус наверх, как настоящий сервис
            raise GRPCError(e.status, e.message) from None

    # --- обработчики -------------------------------------------------------
    @staticmethod
    def ok(size: int):
        async def h(req: bytes) -> bytes:
            return b"\x01" * size
        return h

    async def chaos(self, req: bytes) -> bytes:
        ms, sec = (float(x) for x in req.decode().split(","))
        self.chaos_extra, self.chaos_until = ms / 1000, time.time() + sec
        return b"ok"

    async def login(self, req: bytes) -> bytes:
        if req != b"secret":
            raise GRPCError(Status.UNAUTHENTICATED, "bad credentials")
        return b"token-" + os.urandom(8).hex().encode()

    async def login_proxy(self, req: bytes) -> bytes:
        return await self.call("auth", "/shop.Auth/Login", req)

    async def browse(self, req: bytes) -> bytes:
        return await self.call("catalog", "/shop.Catalog/List", req)

    async def checkout(self, req: bytes) -> bytes:
        await self.call("auth", "/shop.Auth/Verify", b"token")
        return await self.call("orders", "/shop.Orders/Create", req)

    async def create_order(self, req: bytes) -> bytes:
        await self.call("payments", "/shop.Payments/Charge", req)
        return b"order-" + os.urandom(4).hex().encode()


def _parse_downstreams(s: str) -> dict[str, tuple[str, int]]:
    out = {}
    for item in filter(None, s.split(";")):
        name, addr = item.split("=")
        host, port = addr.rsplit(":", 1)
        out[name] = (host, int(port))
    return out


async def main() -> None:
    host, port = os.environ["LISTEN"].rsplit(":", 1)
    svc = ShopService(os.environ["SERVICE_NAME"], host, float(os.environ.get("LATENCY_MS", "5")),
                      _parse_downstreams(os.environ.get("DOWNSTREAMS", "")))
    server = Server([svc], codec=RawCodec())
    await server.start(host, int(port))
    print(f"{svc.name} listening on {host}:{port}", flush=True)
    await server.wait_closed()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

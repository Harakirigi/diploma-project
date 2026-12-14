"""Разбор L7 поверх TCP: сборка потока байтов и HTTP/2 / gRPC.

HTTP/2 бинарный: данные идут кадрами (frames), заголовки сжаты HPACK, у которого есть
динамическая таблица — общее состояние на всё соединение. Поэтому:

* байты каждого направления собираются по порядку TCP sequence (повторы отбрасываются,
  опередившие сегменты ждут в буфере);
* кадры разбираются строго по порядку, отдельный HPACK-декодер на направление;
* в одном соединении параллельно идут много запросов — каждый в своём stream id;
* статус gRPC приходит в трейлерах (`grpc-status`), а не в коде HTTP.

Если агент подключился к уже идущему соединению (не видел преамбулу и начало HPACK-таблицы),
заголовки декодировать нельзя, но кадры и тайминги запросов видны: задержка считается,
метод и статус помечаются как неизвестные («late join»).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from hpack import Decoder
from hpack.exceptions import HPACKError

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION = range(10)
END_STREAM, END_HEADERS, PADDED, PRIORITY_FLAG = 0x1, 0x4, 0x8, 0x20
SETTINGS_HEADER_TABLE_SIZE = 0x1
MAX_FRAME = 1 << 24

# коды gRPC, которые означают сбой сервера (аналог 5xx) и отказ в доступе (аналог 401/403)
GRPC_SERVER_ERRORS = {2, 4, 13, 14, 15}          # UNKNOWN, DEADLINE_EXCEEDED, INTERNAL, UNAVAILABLE, DATA_LOSS
GRPC_AUTH_ERRORS = {7, 16}                       # PERMISSION_DENIED, UNAUTHENTICATED
GRPC_NAMES = {0: "OK", 1: "CANCELLED", 2: "UNKNOWN", 3: "INVALID_ARGUMENT", 4: "DEADLINE_EXCEEDED",
              5: "NOT_FOUND", 6: "ALREADY_EXISTS", 7: "PERMISSION_DENIED", 8: "RESOURCE_EXHAUSTED",
              9: "FAILED_PRECONDITION", 10: "ABORTED", 11: "OUT_OF_RANGE", 12: "UNIMPLEMENTED",
              13: "INTERNAL", 14: "UNAVAILABLE", 15: "DATA_LOSS", 16: "UNAUTHENTICATED"}


class TcpStream:
    """Сборка байтов одного направления TCP по sequence number."""

    MAX_OOO = 256           # сколько опередивших сегментов держим, ожидая пропущенный

    def __init__(self):
        self.next: Optional[int] = None
        self.buf = bytearray()
        self.ooo: dict[int, bytes] = {}
        self.broken = False   # пропуск, который так и не заполнился: поток рассинхронизирован

    def add(self, seq: int, data: bytes) -> None:
        if self.broken or not data:
            return
        if seq < 0:                                   # нет seq (симулятор) — порядок прихода
            self.buf += data
            return
        if self.next is None:
            self.next = seq
        d = (seq - self.next) & 0xFFFFFFFF            # с учётом переполнения 32-битного seq
        if d >= 0x80000000:                           # сегмент позади next: повтор или перекрытие
            back = (self.next - seq) & 0xFFFFFFFF
            if back >= len(data):
                return
            data, d = data[back:], 0
        if d == 0:
            self.buf += data
            self.next = (self.next + len(data)) & 0xFFFFFFFF
            while self.next in self.ooo:
                chunk = self.ooo.pop(self.next)
                self.buf += chunk
                self.next = (self.next + len(chunk)) & 0xFFFFFFFF
        elif len(self.ooo) < self.MAX_OOO:
            self.ooo.setdefault(seq, data)
        else:
            self.broken = True


@dataclass
class H2Request:
    stream_id: int
    ts: float
    method: str = "?"
    path: str = "?"
    authority: str = ""
    content_type: str = ""
    req_bytes: int = 0
    resp_bytes: int = 0
    status: int = 0
    grpc_status: Optional[int] = None
    first_resp_ts: Optional[float] = None
    end_ts: Optional[float] = None
    reset: bool = False

    @property
    def is_grpc(self) -> bool:
        return self.content_type.startswith("application/grpc")


@dataclass
class _Dir:
    tcp: TcpStream = field(default_factory=TcpStream)
    hpack: Decoder = field(default_factory=Decoder)
    hpack_ok: bool = True
    cont: Optional[tuple] = None                  # незавершённый блок заголовков (sid, flags, bytes)


class H2Connection:
    """Пассивный разбор одного HTTP/2-соединения в обе стороны."""

    def __init__(self, client: tuple, preface_seen: bool, isn: tuple = (None, None)):
        self.client = client                      # (ip, port) инициатора соединения
        self.preface_needed = preface_seen
        self.late_join = not preface_seen
        self.d = {True: _Dir(), False: _Dir()}    # True = клиент -> сервер
        # ISN из рукопожатия: без него началом потока считается первый увиденный сегмент
        self.d[True].tcp.next, self.d[False].tcp.next = isn
        self.streams: dict[int, H2Request] = {}
        self.done: list[H2Request] = []
        self.frames = 0
        self.desync = False
        if self.late_join:
            for side in self.d.values():
                side.hpack_ok = False

    # ------------------------------------------------------------------
    def feed(self, from_client: bool, seq: int, payload: bytes, ts: float) -> list[H2Request]:
        side = self.d[from_client]
        side.tcp.add(seq, payload)
        buf = side.tcp.buf
        if from_client and self.preface_needed:
            if bytes(buf[:len(H2_PREFACE)]) != H2_PREFACE[:len(buf)]:
                self.desync = True                    # клиент не прислал преамбулу — это не HTTP/2
                return []
            if len(buf) < len(H2_PREFACE):
                return []
            del buf[:len(H2_PREFACE)]
            self.preface_needed = False
        while len(buf) >= 9 and not self.desync:
            length = int.from_bytes(buf[0:3], "big")
            ftype, flags = buf[3], buf[4]
            sid = int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
            if length > MAX_FRAME or ftype > CONTINUATION:
                self.desync = True
                break
            if len(buf) < 9 + length:
                break
            body = bytes(buf[9:9 + length])
            del buf[:9 + length]
            self.frames += 1
            self._frame(from_client, side, ftype, flags, sid, body, ts)
        out, self.done = self.done, []
        return out

    # ------------------------------------------------------------------
    def _frame(self, from_client, side, ftype, flags, sid, body, ts):
        if ftype == SETTINGS and not flags & 0x1:
            # размер таблицы HPACK, объявленный стороной, ограничивает кодер ПРОТИВОПОЛОЖНОЙ стороны
            for i in range(0, len(body) - 5, 6):
                ident = int.from_bytes(body[i:i + 2], "big")
                if ident == SETTINGS_HEADER_TABLE_SIZE:
                    self.d[not from_client].hpack.max_allowed_table_size = int.from_bytes(body[i + 2:i + 6], "big")
            return
        if ftype in (HEADERS, CONTINUATION):
            if ftype == HEADERS:
                block = body
                if flags & PADDED:
                    pad = block[0]
                    block = block[1:len(block) - pad]
                if flags & PRIORITY_FLAG:
                    block = block[5:]
                side.cont = (sid, flags, block)
            elif side.cont and side.cont[0] == sid:
                side.cont = (sid, side.cont[1] | (flags & END_HEADERS), side.cont[2] + body)
            else:
                return
            if not flags & END_HEADERS:
                return
            sid, hflags, block = side.cont
            side.cont = None
            headers = self._decode(side, block)
            self._on_headers(from_client, sid, hflags, headers, ts)
            return
        if ftype == DATA:
            r = self.streams.get(sid)
            if r is None and from_client and sid % 2 == 1:
                r = self.streams[sid] = H2Request(sid, ts)
            if r is not None:
                if from_client:
                    r.req_bytes += len(body)
                else:
                    r.resp_bytes += len(body)
                    r.first_resp_ts = r.first_resp_ts or ts
                if flags & END_STREAM and not from_client:
                    self._finish(sid, ts)
            return
        if ftype == RST_STREAM and sid in self.streams:
            self.streams[sid].reset = True
            self._finish(sid, ts)

    def _decode(self, side: _Dir, block: bytes) -> Optional[dict]:
        if not side.hpack_ok:
            return None
        try:
            return {k: v for k, v in side.hpack.decode(block)}
        except (HPACKError, IndexError, ValueError, UnicodeDecodeError):
            side.hpack_ok = False                 # таблица рассинхронизирована — дальше только тайминги
            return None

    def _on_headers(self, from_client, sid, flags, h: Optional[dict], ts):
        if from_client:
            if sid not in self.streams:
                r = self.streams[sid] = H2Request(sid, ts)
                if h:
                    r.method = h.get(":method", "?")
                    r.path = h.get(":path", "?").split("?", 1)[0]
                    r.authority = h.get(":authority", "")
                    r.content_type = h.get("content-type", "")
            return
        r = self.streams.get(sid)
        if r is None:
            return
        r.first_resp_ts = r.first_resp_ts or ts
        if h:
            if ":status" in h:
                r.status = int(h[":status"])
            if "grpc-status" in h:
                r.grpc_status = int(h["grpc-status"])
            if not r.content_type and h.get("content-type", "").startswith("application/grpc"):
                r.content_type = h["content-type"]
        if flags & END_STREAM:
            self._finish(sid, ts)

    def _finish(self, sid, ts):
        r = self.streams.pop(sid, None)
        if r is not None:
            r.end_ts = ts
            self.done.append(r)


def looks_like_h2_frames(payload: bytes) -> bool:
    """Эвристика для «late join»: сегмент целиком состоит из корректных кадров HTTP/2."""
    i, n = 0, 0
    while i + 9 <= len(payload):
        length = int.from_bytes(payload[i:i + 3], "big")
        ftype = payload[i + 3]
        if ftype > CONTINUATION or length > 1 << 20:
            return False
        i += 9 + length
        n += 1
    return n > 0 and i == len(payload)

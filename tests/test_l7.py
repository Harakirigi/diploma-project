"""Юнит-тесты разбора HTTP/2 / gRPC и сборки TCP-потока."""
import struct

from hpack import Encoder

from netscope.flows import FlowAggregator
from netscope.l7 import (DATA, END_HEADERS, END_STREAM, H2_PREFACE, HEADERS, CONTINUATION, RST_STREAM,
                         SETTINGS, H2Connection, TcpStream, looks_like_h2_frames)
from netscope.models import PacketRecord


def frame(ftype, flags, sid, body=b""):
    return len(body).to_bytes(3, "big") + bytes([ftype, flags]) + struct.pack(">I", sid) + body


def grpc_msg(n):
    return b"\x00" + n.to_bytes(4, "big") + b"x" * n


class Peer:
    """Кодер одной стороны соединения: собирает кадры с общей HPACK-таблицей."""

    def __init__(self):
        self.enc = Encoder()

    def headers(self, sid, hdrs, end_stream=False):
        return frame(HEADERS, END_HEADERS | (END_STREAM if end_stream else 0), sid, self.enc.encode(hdrs))


def req_headers(path, method="POST"):
    return [(":method", method), (":scheme", "http"), (":path", path), (":authority", "payments:50051"),
            ("content-type", "application/grpc"), ("te", "trailers")]


def grpc_req(cli, sid, path, size=10):
    return cli.headers(sid, req_headers(path)) + frame(DATA, END_STREAM, sid, grpc_msg(size))


def grpc_resp(srv, sid, status=0, size=10):
    return (srv.headers(sid, [(":status", "200"), ("content-type", "application/grpc")])
            + frame(DATA, 0, sid, grpc_msg(size)) + srv.headers(sid, [("grpc-status", str(status))], end_stream=True))


def grpc_call(cli, srv, sid, path, status=0, size=10):
    """Байты клиента и сервера для одного унарного gRPC-вызова."""
    return grpc_req(cli, sid, path, size), grpc_resp(srv, sid, status, size)


# ---------------------------------------------------------------- TCP
def test_tcp_stream_reorders_and_drops_retransmits():
    s = TcpStream()
    s.add(1000, b"abc")
    s.add(1006, b"ghi")          # опередил
    s.add(1000, b"abc")          # повтор
    assert bytes(s.buf) == b"abc"
    s.add(1003, b"def")          # заполнил дыру
    assert bytes(s.buf) == b"abcdefghi"
    s.add(1007, b"hijk")         # частичное перекрытие
    assert bytes(s.buf) == b"abcdefghijk"


def test_tcp_stream_handles_seq_wraparound():
    s = TcpStream()
    s.add(0xFFFFFFFE, b"ab")
    s.add(2, b"ef")
    s.add(0, b"cd")
    assert bytes(s.buf) == b"abcdef" and s.next == 4


def test_tcp_stream_gives_up_on_unfilled_gap():
    s = TcpStream()
    s.add(0, b"a")
    for i in range(TcpStream.MAX_OOO + 1):
        s.add(10 + i * 10, b"x")
    assert s.broken


# ---------------------------------------------------------------- HTTP/2
def test_h2_unary_grpc_calls_multiplexed_and_out_of_order():
    cli, srv = Peer(), Peer()
    conn = H2Connection(("10.0.0.1", 40000), preface_seen=True, isn=(100, 5000))
    settings = frame(SETTINGS, 0, 0, struct.pack(">HI", 4, 65535))
    c1, c3 = grpc_req(cli, 1, "/shop.Payments/Charge"), grpc_req(cli, 3, "/shop.Auth/Login")
    s3, s1 = grpc_resp(srv, 3, status=16), grpc_resp(srv, 1, status=0)   # HPACK кодирует в порядке отправки
    cbytes = H2_PREFACE + settings + c1 + c3
    sbytes = frame(SETTINGS, 0, 0) + s3 + s1           # ответы в обратном порядке

    # клиентские сегменты приходят перемешанными
    half = len(cbytes) // 2
    assert conn.feed(True, 100 + half, cbytes[half:], 1.0) == []
    assert conn.feed(True, 100, cbytes[:half], 1.0) == []
    out = conn.feed(False, 5000, sbytes, 1.25)
    assert [r.path for r in out] == ["/shop.Auth/Login", "/shop.Payments/Charge"]
    login, charge = out
    assert login.grpc_status == 16 and login.is_grpc and login.status == 200
    assert charge.grpc_status == 0 and charge.method == "POST"
    assert charge.end_ts - charge.ts == 0.25
    assert charge.req_bytes == 15 and charge.resp_bytes == 15


def test_h2_hpack_dynamic_table_survives_many_requests():
    cli, srv = Peer(), Peer()
    conn = H2Connection(("c", 1), preface_seen=True)
    conn.feed(True, -1, H2_PREFACE, 0)
    paths = []
    for i in range(50):
        sid = 2 * i + 1
        c, s = grpc_call(cli, srv, sid, f"/svc.S/M{i % 3}", status=i % 2 * 14)
        conn.feed(True, -1, c, i)
        paths += [(r.path, r.grpc_status) for r in conn.feed(False, -1, s, i + 0.01)]
    assert len(paths) == 50
    assert paths[4] == ("/svc.S/M1", 0) and paths[5] == ("/svc.S/M2", 14)
    assert all(d.hpack_ok for d in conn.d.values())


def test_h2_continuation_trailers_only_and_rst():
    cli, srv = Peer(), Peer()
    conn = H2Connection(("c", 1), preface_seen=True)
    block = cli.enc.encode(req_headers("/a.B/C"))
    c = (H2_PREFACE + frame(HEADERS, 0, 1, block[:5]) + frame(CONTINUATION, END_HEADERS, 1, block[5:])
         + frame(DATA, END_STREAM, 1, grpc_msg(3)) + cli.headers(3, req_headers("/a.B/D")))
    conn.feed(True, -1, c, 0)
    # trailers-only ответ: один HEADERS с :status и grpc-status, END_STREAM
    out = conn.feed(False, -1, srv.headers(1, [(":status", "200"), ("content-type", "application/grpc"),
                                               ("grpc-status", "7")], end_stream=True), 0.1)
    assert out[0].path == "/a.B/C" and out[0].grpc_status == 7
    out = conn.feed(True, -1, frame(RST_STREAM, 0, 3, struct.pack(">I", 8)), 0.5)
    assert out[0].path == "/a.B/D" and out[0].reset


def test_h2_late_join_keeps_timings_without_headers():
    cli, srv = Peer(), Peer()
    cli.enc.encode(req_headers("/x.Y/Z"))      # таблица уже заполнена до старта захвата
    c, s = grpc_call(cli, srv, 41, "/x.Y/Z")
    assert looks_like_h2_frames(c) and not looks_like_h2_frames(b"GET / HTTP/1.1\r\n\r\n")
    conn = H2Connection(("c", 1), preface_seen=False)
    conn.feed(True, -1, c, 1.0)
    out = conn.feed(False, -1, s, 1.3)
    assert len(out) == 1 and out[0].path == "?" and abs(out[0].end_ts - out[0].ts - 0.3) < 1e-9


# ---------------------------------------------------------------- интеграция с агрегатором
def _pkts(cli_ip, srv_ip, cbytes, sbytes, t0):
    seq_c, seq_s = 1000, 9000
    ps = [PacketRecord(t0, cli_ip, srv_ip, 40001, 50051, flags="S", seq=seq_c - 1),
          PacketRecord(t0 + 0.001, srv_ip, cli_ip, 50051, 40001, flags="SA", seq=seq_s - 1),
          PacketRecord(t0 + 0.002, cli_ip, srv_ip, 40001, 50051, flags="A", seq=seq_c)]
    for i in range(0, len(cbytes), 100):            # режем на сегменты по 100 байт
        ps.append(PacketRecord(t0 + 0.003, cli_ip, srv_ip, 40001, 50051, flags="PA",
                               payload=cbytes[i:i + 100], seq=seq_c + i))
    ps.append(PacketRecord(t0 + 0.2, srv_ip, cli_ip, 50051, 40001, flags="PA", payload=sbytes, seq=seq_s))
    return ps


def test_aggregator_emits_grpc_transactions():
    cli, srv = Peer(), Peer()
    c1, s1 = grpc_call(cli, srv, 1, "/shop.Payments/Charge", size=300)
    c3, s3 = grpc_call(cli, srv, 3, "/shop.Auth/Login", status=16)
    names = {"10.0.1.2": "frontend", "10.0.1.5": "payments"}
    got = []
    agg = FlowAggregator(on_http=lambda tx, f: got.append(tx), resolve=lambda ip: names.get(ip, ip))
    for p in _pkts("10.0.1.2", "10.0.1.5", H2_PREFACE + frame(SETTINGS, 0, 0) + c1 + c3, s1 + s3, 10.0):
        agg.process(p)
    assert [(t.path, t.protocol, t.grpc_status) for t in got] == [
        ("/shop.Payments/Charge", "grpc", 0), ("/shop.Auth/Login", "grpc", 16)]
    assert got[0].src == "frontend" and got[0].dst == "payments" and got[0].client_ip == "10.0.1.2"
    assert got[1].auth_failed and not got[1].is_error and got[1].code == "grpc_UNAUTHENTICATED"
    assert abs(got[0].latency - 0.197) < 1e-6
    assert agg.l7_stats["h2_connections"] == 1
    agg.flush()
    assert not agg.l7


def test_aggregator_server_settings_first_and_low_client_port():
    """Сервер HTTP/2 шлёт SETTINGS раньше преамбулы клиента, а порт клиента меньше 50051
    (на Windows 50051 сам попадает в эфемерный диапазон) — клиент определяется по SYN."""
    cli, srv = Peer(), Peer()
    c, s = grpc_call(cli, srv, 1, "/shop.Catalog/List")
    C, S = ("10.0.1.2", 49800), ("10.0.1.6", 50051)
    pk = [PacketRecord(0.0, C[0], S[0], C[1], S[1], flags="S", seq=99),
          PacketRecord(0.001, S[0], C[0], S[1], C[1], flags="SA", seq=499),
          PacketRecord(0.002, S[0], C[0], S[1], C[1], flags="PA", payload=frame(SETTINGS, 0, 0), seq=500),
          PacketRecord(0.003, C[0], S[0], C[1], S[1], flags="PA", payload=H2_PREFACE + frame(SETTINGS, 0, 0) + c,
                       seq=100),
          PacketRecord(0.05, S[0], C[0], S[1], C[1], flags="PA", payload=s, seq=509)]
    got = []
    agg = FlowAggregator(on_http=lambda tx, f: got.append(tx))
    for p in pk:
        agg.process(p)
    assert [(t.client_ip, t.path, t.grpc_status) for t in got] == [("10.0.1.2", "/shop.Catalog/List", 0)]
    assert agg.l7_stats == {"h2_connections": 1, "h2_late_join": 0, "h2_desync": 0}

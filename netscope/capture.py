"""Источники пакетов: живой захват (Scapy/libpcap/Npcap) и чтение PCAP.

Оба источника приводят пакеты к PacketRecord, поэтому дальнейший конвейер
не зависит от способа получения трафика. В Kubernetes захват планируется
выполнять агентом-DaemonSet на интерфейсах узла (или через eBPF).
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable, Iterator, Optional

from .models import PacketRecord


def _to_record(pkt) -> Optional[PacketRecord]:
    from scapy.layers.inet import IP, TCP, UDP

    if IP not in pkt:
        return None
    ip = pkt[IP]
    if TCP in pkt:
        l4 = pkt[TCP]
        return PacketRecord(
            ts=float(pkt.time), src_ip=ip.src, dst_ip=ip.dst,
            src_port=int(l4.sport), dst_port=int(l4.dport), proto="TCP",
            size=len(pkt), flags=str(l4.flags), payload=bytes(l4.payload), seq=int(l4.seq),
        )
    if UDP in pkt:
        l4 = pkt[UDP]
        return PacketRecord(
            ts=float(pkt.time), src_ip=ip.src, dst_ip=ip.dst,
            src_port=int(l4.sport), dst_port=int(l4.dport), proto="UDP", size=len(pkt),
        )
    return None


def read_pcap(path: str | Path) -> Iterator[PacketRecord]:
    import scapy.layers.inet  # noqa: F401  регистрация слоёв для разбора link-type
    import scapy.layers.l2  # noqa: F401
    from scapy.utils import PcapReader

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            rec = _to_record(pkt)
            if rec is not None:
                yield rec


def live_capture(callback: Callable[[PacketRecord], None], iface: str | None = None,
                 bpf: str = "tcp or udp", count: int = 0, timeout: float | None = None) -> None:
    """Захват с интерфейса (нужны права root / Npcap на Windows)."""
    from scapy.all import sniff

    def _prn(pkt):
        rec = _to_record(pkt)
        if rec is not None:
            callback(rec)

    sniff(iface=iface, filter=bpf, prn=_prn, store=False, count=count, timeout=timeout)


def write_pcap(records, path: str | Path, limit: int | None = None) -> int:
    """Сохранить PacketRecord в PCAP (для проверки в Wireshark и для регрессионных тестов)."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw
    from scapy.utils import PcapWriter

    n = 0
    with PcapWriter(str(path), sync=False) as w:
        for r in records:
            if r.proto != "TCP":
                continue
            pkt = Ether() / IP(src=r.src_ip, dst=r.dst_ip) / TCP(sport=r.src_port, dport=r.dst_port, flags=r.flags or "A",
                                                             seq=r.seq if r.seq >= 0 else 0)
            if r.payload:
                pkt = pkt / Raw(r.payload)
            pkt.time = r.ts
            w.write(pkt)
            n += 1
            if limit and n >= limit:
                break
    return n

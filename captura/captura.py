# -*- coding: utf-8 -*-
"""
Módulo de Captura de Red (Integrante 2)
Responsable de leer paquetes desde un archivo .pcap o en vivo desde la interfaz de red usando Scapy.
"""

import os
import queue
from typing import Any, Dict, Generator, Optional
from scapy.all import AsyncSniffer, IP, PcapReader, TCP, UDP, sniff


def _calcular_longitud_payload(pkt, capa_ip) -> int:
    """
    Calcula la longitud real de los datos útiles (payload) de TCP/UDP usando
    las cabeceras IP/TCP (excluyendo cabeceras y relleno Ethernet), igual que CICFlowMeter.
    """
    ip_total = capa_ip.len if capa_ip.len is not None else len(capa_ip)
    ip_header = (capa_ip.ihl if capa_ip.ihl is not None else 5) * 4

    if pkt.haslayer(TCP):
        capa_tcp = pkt[TCP]
        tcp_header = (capa_tcp.dataofs if capa_tcp.dataofs is not None else 5) * 4
        return max(0, int(ip_total - ip_header - tcp_header))

    if pkt.haslayer(UDP):
        capa_udp = pkt[UDP]
        udp_total = capa_udp.len if capa_udp.len is not None else max(0, ip_total - ip_header)
        return max(0, int(udp_total - 8))

    return 0


def extraer_info_paquete(pkt) -> Optional[Dict[str, Any]]:
    """
    Extrae la información fundamental de un paquete de red.
    Retorna un diccionario con los datos o None si el paquete no es IP/TCP/UDP.
    """
    if not pkt.haslayer(IP):
        return None

    capa_ip = pkt[IP]
    ip_origen = capa_ip.src
    ip_destino = capa_ip.dst
    longitud_trama = len(pkt)
    longitud_payload = _calcular_longitud_payload(pkt, capa_ip)
    marca_tiempo = float(pkt.time)

    puerto_origen = 0
    puerto_destino = 0
    protocolo = capa_ip.proto
    flags_tcp = ""

    if pkt.haslayer(TCP):
        capa_tcp = pkt[TCP]
        puerto_origen = capa_tcp.sport
        puerto_destino = capa_tcp.dport
        flags_tcp = str(capa_tcp.flags)
    elif pkt.haslayer(UDP):
        capa_udp = pkt[UDP]
        puerto_origen = capa_udp.sport
        puerto_destino = capa_udp.dport
    else:
        # Otros protocolos sobre IP (ej. ICMP)
        return None

    return {
        "tiempo": marca_tiempo,
        "ip_origen": ip_origen,
        "ip_destino": ip_destino,
        "puerto_origen": puerto_origen,
        "puerto_destino": puerto_destino,
        "protocolo": protocolo,
        "longitud": longitud_payload,
        "longitud_trama": longitud_trama,
        "flags_tcp": flags_tcp,
    }


def leer_pcap(ruta_pcap: str) -> Generator[Dict[str, Any], None, None]:
    """
    Lee un archivo .pcap de forma eficiente (paquete por paquete)
    usando un generador (yield) para no saturar la memoria RAM.
    """
    if not os.path.exists(ruta_pcap):
        raise FileNotFoundError(f"No se encontró el archivo PCAP en: {ruta_pcap}")

    with PcapReader(ruta_pcap) as lector:
        for pkt in lector:
            info = extraer_info_paquete(pkt)
            if info is not None:
                yield info


def capturar_en_vivo(
    interfaz: Optional[str] = None,
    filtro_bpf: str = "ip and (tcp or udp)",
    cantidad: int = 0,
) -> Generator[Dict[str, Any], None, None]:
    """
    Captura paquetes en tiempo real de forma bloqueante (útil para pruebas puntuales).
    """
    for pkt in sniff(iface=interfaz, filter=filtro_bpf, count=cantidad, store=False):
        info = extraer_info_paquete(pkt)
        if info is not None:
            yield info


def iniciar_captura_asincrona(
    cola_paquetes: "queue.Queue[Dict[str, Any]]",
    interfaz: Optional[str] = None,
    filtro_bpf: str = "ip and (tcp or udp)",
) -> AsyncSniffer:
    """
    Inicia un sniffer asíncrono en segundo plano que deposita paquetes IP/TCP/UDP
    en una cola thread-safe sin bloquear el temporizador de expiración de flujos.
    """
    def _al_recibir(pkt) -> None:
        info = extraer_info_paquete(pkt)
        if info is not None:
            try:
                cola_paquetes.put_nowait(info)
            except queue.Full:
                pass  # Evitar colapso de RAM si hay una ráfaga extrema superior a la capacidad

    sniffer = AsyncSniffer(
        iface=interfaz,
        filter=filtro_bpf,
        prn=_al_recibir,
        store=False,
    )
    sniffer.start()
    return sniffer

# -*- coding: utf-8 -*-
"""
Correlacionador Temporal entre Flujos (Integrante 2)
Complementa a la IA detectando ráfagas reales de escaneo de puertos (PortScan)
o inundación de conexiones (DoS) entre múltiples flujos de una misma IP origen.
"""

from collections import defaultdict, deque
from typing import Deque, Dict, Optional, Set, Tuple

from captura.flujos import FlujoRed


class CorrelacionadorRed:
    """
    Analiza ventanas deslizantes de tiempo por IP origen para atrapar ataques reales
    de herramientas como nmap o hping3 cuyos paquetes individuales tienen 0 bytes de payload.
    """

    def __init__(
        self,
        ventana_segundos: float = 5.0,
        umbral_puertos_portscan: int = 5,
        umbral_flujos_dos: int = 40,
    ):
        self.ventana_segundos = ventana_segundos
        self.umbral_puertos_portscan = umbral_puertos_portscan
        self.umbral_flujos_dos = umbral_flujos_dos
        # ip_origen -> deque de (tiempo, ip_destino, puerto_destino)
        self._historial: Dict[str, Deque[Tuple[float, str, int]]] = defaultdict(deque)

    def _limpiar_ventana(self, src_ip: str, ahora: float) -> None:
        cola = self._historial[src_ip]
        limite = ahora - self.ventana_segundos
        while cola and cola[0][0] < limite:
            cola.popleft()

    def evaluar_correlacion(self, flujo: FlujoRed) -> Optional[str]:
        """
        Registra el flujo reciente y retorna 'PortScan' o 'DoS' si detecta
        una ráfaga anómala dentro de la ventana temporal, o None si no aplica.
        """
        ahora = flujo.tiempo_ultimo
        src = flujo.ip_origen
        dst = flujo.ip_destino
        dport = int(flujo.puerto_destino)

        cola = self._historial[src]
        cola.append((ahora, dst, dport))
        self._limpiar_ventana(src, ahora)

        puertos_distintos: Set[int] = set()
        flujos_mismo_destino_puerto = 0

        for _, hist_dst, hist_dport in cola:
            if hist_dst == dst:
                puertos_distintos.add(hist_dport)
                if hist_dport == dport:
                    flujos_mismo_destino_puerto += 1

        if len(puertos_distintos) >= self.umbral_puertos_portscan:
            return "PortScan_Correlacion"
        if flujos_mismo_destino_puerto >= self.umbral_flujos_dos:
            return "DoS_Correlacion"
        return None

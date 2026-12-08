# -*- coding: utf-8 -*-
"""
Módulo de Gestión de Flujos de Red (Integrante 2)
Agrupa paquetes individuales en conversaciones bidireccionales (flujos de 5 tuplas).
"""

import time
from typing import Any, Dict, List, Optional, Tuple


class FlujoRed:
    """
    Representa una conversación bidireccional entre dos equipos de red.
    """

    def __init__(self, primer_paquete: Dict[str, Any]):
        # La dirección del primer paquete establece el sentido 'Forward' (hacia adelante)
        self.ip_origen = primer_paquete["ip_origen"]
        self.ip_destino = primer_paquete["ip_destino"]
        self.puerto_origen = primer_paquete["puerto_origen"]
        self.puerto_destino = primer_paquete["puerto_destino"]
        self.protocolo = primer_paquete["protocolo"]

        self.tiempo_inicio = primer_paquete["tiempo"]
        self.tiempo_ultimo = primer_paquete["tiempo"]

        # Listas de longitudes de payload (compatibles con CICFlowMeter / CIC-IDS2017)
        self.fwd_paquetes: List[int] = [primer_paquete["longitud"]]
        self.bwd_paquetes: List[int] = []

        # Total real de bytes en el cable (Ethernet/IP/TCP/Payload) para monitoreo en Grafana
        self.total_bytes_trama: int = int(
            primer_paquete.get("longitud_trama", primer_paquete["longitud"])
        )

        # Estado de terminación (banderas TCP FIN o RST)
        flags = primer_paquete.get("flags_tcp", "")
        self.finalizado = "F" in flags or "R" in flags

    def agregar_paquete(self, paquete: Dict[str, Any]) -> None:
        """
        Agrega un nuevo paquete al flujo identificando si va hacia adelante (Fwd) o hacia atrás (Bwd).
        """
        self.tiempo_ultimo = paquete["tiempo"]
        self.total_bytes_trama += int(paquete.get("longitud_trama", paquete["longitud"]))

        if paquete["ip_origen"] == self.ip_origen and paquete["puerto_origen"] == self.puerto_origen:
            self.fwd_paquetes.append(paquete["longitud"])
        else:
            self.bwd_paquetes.append(paquete["longitud"])

        flags = paquete.get("flags_tcp", "")
        if "F" in flags or "R" in flags:
            self.finalizado = True

    def ha_expirado(self, tiempo_actual: float, timeout_segundos: float = 15.0) -> bool:
        """Determina si el flujo terminó por inactividad o cierre formal."""
        if self.finalizado:
            return True
        return (tiempo_actual - self.tiempo_ultimo) >= timeout_segundos


class GestorFlujos:
    """
    Administra la colección de flujos activos en memoria.
    """

    def __init__(self, timeout_segundos: float = 15.0):
        self.timeout_segundos = timeout_segundos
        self.flujos_activos: Dict[Tuple, FlujoRed] = {}

    def _obtener_clave_canonica(self, pkt: Dict[str, Any]) -> Tuple:
        """
        Genera una clave que sea idéntica sin importar quién envía y quién responde.
        """
        ip1, ip2 = sorted([pkt["ip_origen"], pkt["ip_destino"]])
        p1, p2 = sorted([pkt["puerto_origen"], pkt["puerto_destino"]])
        return (ip1, ip2, p1, p2, pkt["protocolo"])

    def expirar_inactivos(self, tiempo_actual: Optional[float] = None) -> List[FlujoRed]:
        """
        Cierra y retorna todos los flujos finalizados o que superaron el timeout,
        incluso cuando no han llegado paquetes nuevos a la tarjeta de red.
        """
        ahora = tiempo_actual if tiempo_actual is not None else time.time()
        flujos_terminados: List[FlujoRed] = []
        claves_a_borrar = []

        for clave, flujo in self.flujos_activos.items():
            if flujo.ha_expirado(ahora, self.timeout_segundos):
                flujos_terminados.append(flujo)
                claves_a_borrar.append(clave)

        for clave in claves_a_borrar:
            del self.flujos_activos[clave]

        return flujos_terminados

    def procesar_paquete(self, pkt: Dict[str, Any]) -> List[FlujoRed]:
        """
        Recibe un paquete, lo asocia a su flujo y retorna los flujos que hayan finalizado.
        """
        clave = self._obtener_clave_canonica(pkt)
        flujos_terminados: List[FlujoRed] = []

        if clave in self.flujos_activos:
            flujo = self.flujos_activos[clave]
            flujo.agregar_paquete(pkt)
            if flujo.finalizado:
                flujos_terminados.append(flujo)
                del self.flujos_activos[clave]
        else:
            self.flujos_activos[clave] = FlujoRed(pkt)

        # Limpiar cualquier otro flujo que haya expirado respecto al reloj del paquete actual
        flujos_terminados.extend(self.expirar_inactivos(pkt["tiempo"]))
        return flujos_terminados

    def vaciar_todos(self) -> List[FlujoRed]:
        """Fuerza la finalización de todos los flujos pendientes (útil al terminar un archivo PCAP)."""
        terminados = list(self.flujos_activos.values())
        self.flujos_activos.clear()
        return terminados

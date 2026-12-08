# -*- coding: utf-8 -*-
"""
Sistema de Detección de Intrusiones (IDS) - Orquestador Principal
Proyecto 3: Sensor Embebido con Inteligencia Artificial (UNMSM)

Modos soportados:
  - Modo PCAP (por defecto): ./venv/bin/python3 main.py --pcap data/captura_prueba.pcap
  - Modo Tiempo Real 24/7  : ./venv/bin/python3 main.py --live --iface enp4s0
"""

import argparse
from datetime import datetime
import os
import queue
import signal
import sys
import time
import warnings
from typing import List, Tuple

import pandas as pd

# Ocultar advertencias de compatibilidad entre versiones de scikit-learn
warnings.filterwarnings("ignore")

directorio_base = os.path.dirname(os.path.abspath(__file__))
if directorio_base not in sys.path:
    sys.path.insert(0, directorio_base)

from captura.almacen_sqlite import AlmacenSQLite
from captura.captura import iniciar_captura_asincrona, leer_pcap
from captura.correlacion import CorrelacionadorRed
from captura.extraer_features import extraer_features_flujo
from captura.flujos import FlujoRed, GestorFlujos
from ml.inferencia import MotorInferencia


def _protocolo_texto(proto_num: int) -> str:
    if proto_num == 6:
        return "TCP"
    if proto_num == 17:
        return "UDP"
    return str(proto_num)


def _evaluar_flujo_hibrido(
    flujo: FlujoRed,
    motor: MotorInferencia,
    correlacionador: CorrelacionadorRed,
) -> Tuple[dict, dict]:
    """Combina inferencia ML/DL por flujo con correlación temporal entre flujos."""
    features = extraer_features_flujo(flujo)
    prediccion = motor.evaluar_flujo(features)
    corr = correlacionador.evaluar_correlacion(flujo)

    if prediccion["alerta_general"] == "SOSPECHOSO":
        if prediccion["RandomForest_Clasificacion"] != "BENIGN":
            prediccion["motivo_deteccion"] = f"ML_{prediccion['RandomForest_Clasificacion']}"
        else:
            prediccion["motivo_deteccion"] = "Autoencoder_ZeroDay"
    elif corr is not None:
        prediccion["alerta_general"] = "SOSPECHOSO"
        prediccion["motivo_deteccion"] = corr
    else:
        prediccion["motivo_deteccion"] = "Normal"

    return features, prediccion


def ejecutar_modo_pcap(
    ruta_pcap: str,
    ruta_models: str,
    ruta_db: str,
    ruta_csv: str,
    timeout_segundos: float,
) -> None:
    """Procesa un archivo .pcap grabado, evalúa con IA, guarda en SQLite y exporta CSV."""
    if not os.path.exists(ruta_pcap):
        print(f"[!] Error: No se encontró el archivo PCAP en {ruta_pcap}")
        return

    print("\n[+] 1. Cargando modelos de Inteligencia Artificial (RF, XGBoost, Autoencoder)...")
    motor = MotorInferencia(ruta_modelos=ruta_models)
    almacen = AlmacenSQLite(ruta_db=ruta_db)
    correlacionador = CorrelacionadorRed()

    print(f"\n[+] 2. Leyendo paquetes de red desde: {ruta_pcap}...")
    gestor = GestorFlujos(timeout_segundos=timeout_segundos)

    flujos: List[FlujoRed] = []
    total_paquetes = 0
    for pkt in leer_pcap(ruta_pcap):
        total_paquetes += 1
        flujos.extend(gestor.procesar_paquete(pkt))
    flujos.extend(gestor.vaciar_todos())

    print(f"[✓] Se procesaron {total_paquetes} paquetes de red.")
    print(f"[✓] Se identificaron {len(flujos)} conversaciones/flujos independientes.\n")

    print("=" * 95)
    print(f"{'#':<3} | {'PUERTO':<7} | {'DURACIÓN':<10} | {'PKTS':<4} | {'RF':<8} | {'MOTIVO':<21} | {'ESTADO'}")
    print("-" * 95)

    lote_sqlite: List[Tuple[FlujoRed, dict, dict]] = []
    registros_dash = []
    alertas_detectadas = 0

    for idx, flujo in enumerate(flujos, 1):
        features, prediccion = _evaluar_flujo_hibrido(flujo, motor, correlacionador)
        lote_sqlite.append((flujo, features, prediccion))

        duracion_ms = f"{features['Flow Duration'] / 1000:.2f} ms"
        total_pkts = features["Total Fwd Packets"] + features["Total Backward Packets"]
        estado = prediccion["alerta_general"]
        rf_clasif = prediccion["RandomForest_Clasificacion"]
        motivo = prediccion["motivo_deteccion"]

        if estado == "SOSPECHOSO":
            alertas_detectadas += 1
            etiqueta = "🚨 SOSPECHOSO"
        else:
            etiqueta = "✅ NORMAL"

        print(
            f"{idx:<3} | {features['Destination Port']:<7} | {duracion_ms:<10} | "
            f"{total_pkts:<4} | {rf_clasif:<8} | {motivo:<21} | {etiqueta}"
        )

        registros_dash.append(
            {
                "timestamp": datetime.fromtimestamp(flujo.tiempo_inicio).strftime("%Y-%m-%d %H:%M:%S"),
                "flow_id": f"FLOW-{idx:03d}",
                "src_ip": flujo.ip_origen,
                "dst_ip": flujo.ip_destino,
                "protocol": _protocolo_texto(flujo.protocolo),
                "total_packets": total_pkts,
                "total_bytes": flujo.total_bytes_trama,
                "prediction": "sospechoso" if estado == "SOSPECHOSO" else "normal",
            }
        )

    almacen.registrar_lote(lote_sqlite)
    total_db = almacen.contar_eventos()
    almacen.cerrar()

    pd.DataFrame(registros_dash).to_csv(ruta_csv, index=False)

    print("=" * 85)
    print("\n[RESUMEN FINAL]:")
    print(f" • Total de flujos analizados : {len(flujos)}")
    print(f" • Comunicaciones normales    : {len(flujos) - alertas_detectadas}")
    print(f" • Amenazas detectadas        : {alertas_detectadas}")
    print(f" • Guardados en SQLite        : {ruta_db} ({total_db} eventos totales)")
    print(f" • Exportado CSV compatibilidad: {ruta_csv}")
    print("=" * 85)


def ejecutar_modo_en_vivo(
    interfaz: str,
    ruta_models: str,
    ruta_db: str,
    timeout_segundos: float,
    duracion_segundos: int = 0,
    filtro_bpf: str = "ip and (tcp or udp)",
) -> None:
    """Captura tráfico en tiempo real 24/7, clasifica flujos al expirar y registra en SQLite."""
    print("\n[+] 1. Cargando modelos de Inteligencia Artificial (RF, XGBoost, Autoencoder)...")
    motor = MotorInferencia(ruta_modelos=ruta_models)
    almacen = AlmacenSQLite(ruta_db=ruta_db)
    correlacionador = CorrelacionadorRed()
    gestor = GestorFlujos(timeout_segundos=timeout_segundos)
    cola_paquetes: "queue.Queue[dict]" = queue.Queue(maxsize=10_000)

    ejecutando = True

    def _detener(signum, frame):
        nonlocal ejecutando
        ejecutando = False

    signal.signal(signal.SIGINT, _detener)
    signal.signal(signal.SIGTERM, _detener)

    nombre_iface = interfaz if interfaz else "predeterminada"
    print(f"[+] 2. Iniciando captura EN VIVO en interfaz '{nombre_iface}' (timeout={timeout_segundos}s)...")
    print(f"[+]    Filtro BPF: {filtro_bpf}")
    print(f"[+] 3. Base de datos SQLite activa en: {ruta_db}")
    print("[*] Sensor escuchando. Presiona Ctrl+C para detener ordenadamente.\n")

    sniffer = iniciar_captura_asincrona(cola_paquetes, interfaz=interfaz, filtro_bpf=filtro_bpf)
    inicio_sensor = time.time()
    ultimo_chequeo_timeout = time.time()
    total_flujos = 0
    total_alertas = 0

    def _evaluar_y_guardar(flujos_list: List[FlujoRed]) -> None:
        nonlocal total_flujos, total_alertas
        if not flujos_list:
            return

        lote: List[Tuple[FlujoRed, dict, dict]] = []
        for f in flujos_list:
            feat, pred = _evaluar_flujo_hibrido(f, motor, correlacionador)
            lote.append((f, feat, pred))
            total_flujos += 1

            if pred["alerta_general"] == "SOSPECHOSO":
                total_alertas += 1
                hora = datetime.now().strftime("%H:%M:%S")
                print(
                    f"🚨 [{hora}] ALERTA ({pred['motivo_deteccion']}) | {f.ip_origen}:{f.puerto_origen} -> "
                    f"{f.ip_destino}:{f.puerto_destino} ({_protocolo_texto(f.protocolo)}) | "
                    f"RF={pred['RandomForest_Clasificacion']} | XGB={pred['XGBoost_Clasificacion']} | "
                    f"MSE={pred['Autoencoder_MSE']}"
                )

        almacen.registrar_lote(lote)

    try:
        while ejecutando:
            if duracion_segundos > 0 and (time.time() - inicio_sensor) >= duracion_segundos:
                break

            flujos_cerrados: List[FlujoRed] = []
            try:
                # Esperar brevemente un paquete sin consumir CPU en vacío
                pkt = cola_paquetes.get(timeout=0.5)
                flujos_cerrados.extend(gestor.procesar_paquete(pkt))
                # Vaciar cualquier ráfaga acumulada en la cola
                while not cola_paquetes.empty() and len(flujos_cerrados) < 200:
                    pkt_extra = cola_paquetes.get_nowait()
                    flujos_cerrados.extend(gestor.procesar_paquete(pkt_extra))
            except queue.Empty:
                pass

            ahora = time.time()
            if (ahora - ultimo_chequeo_timeout) >= 1.0:
                flujos_cerrados.extend(gestor.expirar_inactivos(ahora))
                ultimo_chequeo_timeout = ahora

            _evaluar_y_guardar(flujos_cerrados)
    finally:
        print("\n[*] Deteniendo captura y guardando flujos pendientes...")
        try:
            sniffer.stop()
        except Exception:
            pass
        _evaluar_y_guardar(gestor.vaciar_todos())
        total_db = almacen.contar_eventos()
        almacen.cerrar()
        print(
            f"[✓] Sensor detenido limpiamente. Flujos evaluados: {total_flujos} | "
            f"Alertas: {total_alertas} | Total histórico en SQLite: {total_db}"
        )


def parsear_argumentos() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sistema de Detección de Intrusiones (NIDS) - Proyecto 3 UNMSM"
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Activa el modo sensor continuo en tiempo real.",
    )
    parser.add_argument(
        "--iface",
        type=str,
        default=None,
        help="Interfaz de red a escuchar en modo --live (ej. enp4s0).",
    )
    parser.add_argument(
        "--pcap",
        type=str,
        default=os.path.join(directorio_base, "data", "captura_prueba.pcap"),
        help="Ruta del archivo .pcap a analizar en modo archivo.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Segundos de inactividad para cerrar un flujo (por defecto: 5.0).",
    )
    parser.add_argument(
        "--db",
        type=str,
        default=os.path.join(directorio_base, "data", "nids_eventos.db"),
        help="Ruta de la base de datos SQLite (por defecto: data/nids_eventos.db).",
    )
    parser.add_argument(
        "--csv",
        type=str,
        default=os.path.join(directorio_base, "data", "resultados_demo.csv"),
        help="Ruta del CSV exportado en modo archivo.",
    )
    parser.add_argument(
        "--duracion",
        type=int,
        default=0,
        help="Segundos máximos de captura en modo --live (0 = infinito).",
    )
    parser.add_argument(
        "--bpf",
        type=str,
        default="ip and (tcp or udp)",
        help="Filtro BPF de Scapy para captura --live (ej. 'ip and (tcp or udp) and not port 22').",
    )
    return parser.parse_args()


def main() -> None:
    print("=" * 85)
    print(" SISTEMA DE DETECCIÓN DE INTRUSIONES (NIDS) - PROYECTO 3 ")
    print(" Integración: Captura de Red + Flujos 5-Tupla + IA (RF/XGB/AE) + SQLite ")
    print("=" * 85)

    args = parsear_argumentos()
    ruta_models = os.path.join(directorio_base, "models") + "/"

    if args.live:
        ejecutar_modo_en_vivo(
            interfaz=args.iface,
            ruta_models=ruta_models,
            ruta_db=args.db,
            timeout_segundos=args.timeout,
            duracion_segundos=args.duracion,
            filtro_bpf=args.bpf,
        )
    else:
        ejecutar_modo_pcap(
            ruta_pcap=args.pcap,
            ruta_models=ruta_models,
            ruta_db=args.db,
            ruta_csv=args.csv,
            timeout_segundos=args.timeout,
        )


if __name__ == "__main__":
    main()

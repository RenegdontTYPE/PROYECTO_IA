# -*- coding: utf-8 -*-
"""
Gestor de Base de Datos SQLite en modo WAL (Write-Ahead Logging) para Grafana
Proyecto 3: Sensor NIDS Embebido (UNMSM)
"""

from datetime import datetime, timezone
import os
import sqlite3
import time
from typing import Any, Dict, List, Tuple

from captura.flujos import FlujoRed


def _nombre_protocolo(proto_num: int) -> str:
    """Convierte número de protocolo IP a texto legible."""
    if proto_num == 6:
        return "TCP"
    if proto_num == 17:
        return "UDP"
    return str(proto_num)


class AlmacenSQLite:
    """
    Administra la base de datos SQLite del NIDS con soporte de lectura concurrente
    para Grafana y rotación automática para proteger el almacenamiento del servidor.
    """

    def __init__(
        self,
        ruta_db: str,
        max_registros: int = 50_000,
        dias_retencion: int = 7,
    ):
        self.ruta_db = ruta_db
        self.max_registros = max_registros
        self.dias_retencion = dias_retencion
        self._inserciones_desde_rotacion = 0

        carpeta = os.path.dirname(os.path.abspath(ruta_db))
        if carpeta:
            os.makedirs(carpeta, exist_ok=True)

        self.conn = sqlite3.connect(ruta_db, timeout=15.0)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self._inicializar_esquema()

    def _inicializar_esquema(self) -> None:
        """Crea la tabla eventos_nids y sus índices temporales si no existen."""
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS eventos_nids (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                epoch_ms INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                duration_us INTEGER NOT NULL,
                total_packets INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                rf_pred TEXT NOT NULL,
                xgb_pred TEXT NOT NULL,
                ae_mse REAL NOT NULL,
                umbral_superado INTEGER NOT NULL,
                alerta_general TEXT NOT NULL,
                motivo_deteccion TEXT NOT NULL DEFAULT 'Normal'
            );
            """
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_eventos_epoch ON eventos_nids (epoch_ms);"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_eventos_alerta ON eventos_nids (alerta_general);"
        )
        self.conn.commit()

    def _construir_fila(
        self,
        flujo: FlujoRed,
        features: Dict[str, Any],
        prediccion: Dict[str, Any],
    ) -> Tuple:
        """Transforma un flujo evaluado en una tupla lista para inserción SQL."""
        epoch_ms = int(flujo.tiempo_inicio * 1000)
        ts_str = datetime.fromtimestamp(flujo.tiempo_inicio, tz=timezone.utc).astimezone().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        total_pkts = int(features["Total Fwd Packets"] + features["Total Backward Packets"])
        total_bytes = int(flujo.total_bytes_trama)
        return (
            epoch_ms,
            ts_str,
            str(flujo.ip_origen),
            str(flujo.ip_destino),
            int(flujo.puerto_origen),
            int(flujo.puerto_destino),
            _nombre_protocolo(flujo.protocolo),
            int(features["Flow Duration"]),
            total_pkts,
            total_bytes,
            str(prediccion["RandomForest_Clasificacion"]),
            str(prediccion["XGBoost_Clasificacion"]),
            float(prediccion["Autoencoder_MSE"]),
            1 if prediccion["Umbral_Superado"] else 0,
            str(prediccion["alerta_general"]),
            str(prediccion.get("motivo_deteccion", "Normal")),
        )

    def registrar_lote(
        self,
        registros: List[Tuple[FlujoRed, Dict[str, Any], Dict[str, Any]]],
    ) -> None:
        """Inserta uno o varios flujos evaluados en una única transacción rápida."""
        if not registros:
            return

        filas = [self._construir_fila(f, feat, pred) for f, feat, pred in registros]
        self.conn.executemany(
            """
            INSERT INTO eventos_nids (
                epoch_ms, timestamp, src_ip, dst_ip, src_port, dst_port,
                protocol, duration_us, total_packets, total_bytes,
                rf_pred, xgb_pred, ae_mse, umbral_superado, alerta_general, motivo_deteccion
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            filas,
        )
        self.conn.commit()

        self._inserciones_desde_rotacion += len(filas)
        if self._inserciones_desde_rotacion >= 250:
            self.rotar_registros()
            self._inserciones_desde_rotacion = 0

    def rotar_registros(self) -> int:
        """Elimina registros antiguos por fecha o exceso de filas para cuidar el disco."""
        limite_epoch_ms = int((time.time() - self.dias_retencion * 86400) * 1000)
        cur = self.conn.execute(
            "DELETE FROM eventos_nids WHERE epoch_ms < ?;",
            (limite_epoch_ms,),
        )
        borrados = cur.rowcount

        total = self.conn.execute("SELECT COUNT(*) FROM eventos_nids;").fetchone()[0]
        if total > self.max_registros:
            exceso = total - self.max_registros
            cur2 = self.conn.execute(
                """
                DELETE FROM eventos_nids
                WHERE id IN (
                    SELECT id FROM eventos_nids ORDER BY id ASC LIMIT ?
                );
                """,
                (exceso,),
            )
            borrados += cur2.rowcount

        if borrados > 0:
            self.conn.commit()
        return borrados

    def contar_eventos(self) -> int:
        """Retorna el total actual de registros almacenados."""
        return int(self.conn.execute("SELECT COUNT(*) FROM eventos_nids;").fetchone()[0])

    def cerrar(self) -> None:
        """Cierra la conexión SQLite ordenadamente."""
        self.conn.close()

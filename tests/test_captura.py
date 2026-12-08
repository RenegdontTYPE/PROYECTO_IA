# -*- coding: utf-8 -*-
"""
Prueba de Integración: Módulo de Captura -> Flujos -> Características -> Motor ML
Verifica que el Integrante 2 cumpla exactamente con el contrato requerido por el Integrante 1.
"""

import os
import sys
import unittest
import warnings

# Ocultar advertencias de compatibilidad entre versiones de librerías
warnings.filterwarnings('ignore')
warnings.simplefilter('ignore')

# Asegurar importación de módulos del proyecto
directorio_raiz = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if directorio_raiz not in sys.path:
    sys.path.insert(0, directorio_raiz)

from captura.captura import leer_pcap
from captura.correlacion import CorrelacionadorRed
from captura.flujos import FlujoRed, GestorFlujos
from captura.extraer_features import extraer_features_flujo, CARACTERISTICAS_ESPERADAS
from captura.almacen_sqlite import AlmacenSQLite
from ml.inferencia import MotorInferencia

class TestCapturaFlujos(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.ruta_pcap = os.path.join(directorio_raiz, "data", "captura_prueba.pcap")
        cls.ruta_models = os.path.join(directorio_raiz, "models") + "/"
        cls.motor = MotorInferencia(ruta_modelos=cls.ruta_models)

    def test_pcap_existe(self):
        """Verifica que exista el archivo PCAP de prueba."""
        self.assertTrue(os.path.exists(self.ruta_pcap), "El archivo captura_prueba.pcap debe existir en data/")

    def test_extraccion_15_caracteristicas(self):
        """Verifica que cada flujo contenga exactamente las 15 columnas del modelo."""
        gestor = GestorFlujos()
        flujos = []
        for pkt in leer_pcap(self.ruta_pcap):
            flujos.extend(gestor.procesar_paquete(pkt))
        flujos.extend(gestor.vaciar_todos())

        self.assertGreater(len(flujos), 0, "Debe reconstruirse al menos 1 flujo de red.")

        for f in flujos:
            caracteristicas = extraer_features_flujo(f)
            # 1. Comprobar que no falte ninguna variable
            for col in CARACTERISTICAS_ESPERADAS:
                self.assertIn(col, caracteristicas, f"Falta la columna requerida: {col}")
            
            # 2. Comprobar que los tipos sean numéricos
            for k, v in caracteristicas.items():
                self.assertIsInstance(v, (int, float), f"La columna {k} debe ser un valor numérico.")

    def test_compatibilidad_con_motor_inferencia(self):
        """Verifica que el MotorInferencia de Steven pueda evaluar los flujos sin errores."""
        gestor = GestorFlujos()
        flujos = []
        for pkt in leer_pcap(self.ruta_pcap):
            flujos.extend(gestor.procesar_paquete(pkt))
        flujos.extend(gestor.vaciar_todos())

        for f in flujos:
            feat = extraer_features_flujo(f)
            resultado = self.motor.evaluar_flujo(feat)
            self.assertNotIn("error", resultado, f"El motor de inferencia devolvió error: {resultado.get('error')}")
            self.assertIn("alerta_general", resultado)
            self.assertIn("RandomForest_Clasificacion", resultado)
            self.assertIn("XGBoost_Clasificacion", resultado)

    def test_expiracion_silenciosa_y_sqlite(self):
        """Verifica expiración sin paquetes nuevos y almacenamiento SQLite en modo WAL."""
        import tempfile

        gestor = GestorFlujos(timeout_segundos=2.0)
        pkt = {
            "tiempo": 100.0,
            "ip_origen": "192.168.1.50",
            "ip_destino": "192.168.1.100",
            "puerto_origen": 55000,
            "puerto_destino": 80,
            "protocolo": 6,
            "longitud": 0,
            "longitud_trama": 60,
            "flags_tcp": "S",
        }
        self.assertEqual(gestor.procesar_paquete(pkt), [])
        # Antes del timeout no debe expirar
        self.assertEqual(gestor.expirar_inactivos(101.0), [])
        # Después del timeout debe liberar el flujo aunque no lleguen paquetes nuevos
        expirados = gestor.expirar_inactivos(103.0)
        self.assertEqual(len(expirados), 1)
        self.assertEqual(expirados[0].total_bytes_trama, 60)

        feat = extraer_features_flujo(expirados[0])
        pred = self.motor.evaluar_flujo(feat)

        with tempfile.TemporaryDirectory() as tmpdir:
            ruta_db = os.path.join(tmpdir, "test_nids.db")
            almacen = AlmacenSQLite(ruta_db=ruta_db)
            almacen.registrar_lote([(expirados[0], feat, pred)])
            self.assertEqual(almacen.contar_eventos(), 1)
            almacen.cerrar()

    def test_correlacion_portscan_multipuerto(self):
        """Verifica que ráfagas SYN multi-puerto desde la misma IP activen alerta PortScan."""
        corr = CorrelacionadorRed(ventana_segundos=5.0, umbral_puertos_portscan=5)
        detectados = []
        for idx, puerto in enumerate([21, 22, 23, 25, 80, 443]):
            flujo = FlujoRed({
                "tiempo": 200.0 + idx * 0.01,
                "ip_origen": "192.168.1.99",
                "ip_destino": "192.168.1.10",
                "puerto_origen": 45000 + idx,
                "puerto_destino": puerto,
                "protocolo": 6,
                "longitud": 0,
                "longitud_trama": 60,
                "flags_tcp": "S",
            })
            detectados.append(corr.evaluar_correlacion(flujo))
        self.assertIsNone(detectados[0])
        self.assertEqual(detectados[4], "PortScan_Correlacion")
        self.assertEqual(detectados[5], "PortScan_Correlacion")

if __name__ == "__main__":
    unittest.main()

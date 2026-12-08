# 🛡️ Sistema de Detección de Intrusiones en Red (NIDS) con Sensor Embebido e Inteligencia Artificial

> **Proyecto:** Sistema de detección de anomalías y ataques en tráfico de red con un sensor embebido de bajo costo  
> **Institución:** Universidad Nacional Mayor de San Marcos (UNMSM)  
> **Facultad:** Facultad de Ingeniería Electrónica y Eléctrica (FIEE)  
> **Escuela Profesional:** Ingeniería de Telecomunicaciones  
> **Curso:** Inteligencia Artificial — Semestre 2026-II  

---

## 📌 1. Descripción del Proyecto

Este proyecto consiste en el diseño, implementación y evaluación de un **NIDS** (*Network Intrusion Detection System* / Sistema de Detección de Intrusiones en Red) pasivo y de bajo costo desplegado sobre un **servidor Linux embebido (Mini PC / Laptop Debian 12)**.

El sensor captura tráfico en tiempo real —tanto mediante **Port Mirroring** en interfaz cableada (`enp4s0` en modo promiscuo sin IP) como en modo **WiFi controlado** (`wlp2s0`)—, agrupa los paquetes en **flujos bidireccionales de 5-tupla**, calcula **15 características estadísticas en microsegundos** alineadas al estándar académico **CIC-IDS2017** (incluyendo cálculo exacto de *payload* tipo CICFlowMeter), y clasifica el tráfico empleando una **arquitectura híbrida**:

1. **Random Forest (100 árboles):** Clasificación supervisada multiclase (`BENIGN`, `DoS`, `PortScan`).
2. **XGBoost Multiclase:** Alta precisión con mínima tasa de falsos positivos.
3. **Autoencoder en PyTorch:** Red neuronal (`15 → 12 → 8 → 12 → 15`) entrenada solo con tráfico normal para detección no supervisada de anomalías desconocidas (*Zero-Day*, umbral percentil 95: `0.016759`).
4. **Correlación Temporal Deslizante (`CorrelacionadorRed`):** Detecta en ventana de 5 segundos ráfagas reales de escaneo multi-puerto (`nmap`) e inundación (`hping3`) con *payload* nulo (`0` bytes).

Los eventos clasificados se almacenan concurrentemente en **SQLite (modo WAL)** y se visualizan en vivo en un tablero de monitoreo profesional en **Grafana** (conservando también compatibilidad con el prototipo de dashboard en Streamlit).

---

## 🏗️ 2. Arquitectura General del Sistema

```text
[ Red de Prueba: Equipo Atacante (nmap, hping3, curl) + Equipo Visor ]
                      │
                      ▼ (Switch Port Mirroring enp4s0 / WiFi wlp2s0)
    ┌────────────────────────────────────────────────────────────────────┐
    │      SERVIDOR SENSOR NIDS (Debian 12 - systemd AmbientCaps)        │
    │                                                                    │
    │  1. CAPTURA: Scapy AsyncSniffer + filtro BPF configurables         │
    │  2. GESTIÓN: Flujos 5-Tupla + expiración silenciosa por timeout    │
    │  3. EXTRACCIÓN: 15 variables en microsegundos (payload + cable)    │
    │  4. INFERENCIA HÍBRIDA: RF + XGBoost + Autoencoder + Correlación   │
    │  5. PERSISTENCIA: SQLite modo WAL con rotación automática          │
    └────────────────────────────────────────────────────────────────────┘
                      │ (Lectura concurrente vía frser-sqlite-datasource)
                      ▼
    [ Tablero en Tiempo Real en Grafana (http://<IP_SERVIDOR>:3000) ]
```

---

## 📁 3. Estructura del Repositorio

```text
PROYECTO_IA/
├── captura/                  # MÓDULO INTEGRANTE 2: Captura, Flujos, SQLite y Correlación
│   ├── captura.py            # Lectura PCAP (yield), payload RFC y AsyncSniffer en vivo
│   ├── flujos.py             # Gestor de flujos 5-tupla y expiración silenciosa por timeout
│   ├── extraer_features.py   # Cálculo matemático de las 15 variables en microsegundos
│   ├── correlacion.py        # Correlacionador temporal para ráfagas PortScan y DoS reales
│   ├── almacen_sqlite.py     # Persistencia SQLite en modo WAL y rotación automática
│   └── requisitos_captura.md # Especificación formal de variables, fórmulas y unidades
├── dashboard/                # MÓDULO INTEGRANTE 3: Interfaz Web (rama feature/dashboard)
│   └── .gitkeep              # Reservado para la rama Streamlit; producción usa Grafana + SQLite
├── ml/                       # MÓDULO INTEGRANTE 1: Inteligencia Artificial
│   ├── entrenar.py           # Script base original (PortScan)
│   ├── entrenar_completo.py  # Entrenamiento multiclase (BENIGN, DoS, PortScan + Zero-Day)
│   ├── inferencia.py         # Clase MotorInferencia para clasificar flujos en vivo
│   ├── metricas.json         # Métricas reales evaluadas sobre 111,761 flujos de prueba
│   └── matriz_confusion.png  # Matrices de confusión de RF, XGBoost y Autoencoder
├── models/                   # Modelos entrenados listos para inferencia
│   ├── autoencoder.pth       # Pesos del Autoencoder PyTorch
│   ├── features.json         # Contrato de las 15 características esperadas
│   ├── label_encoder.joblib  # Codificador multiclase (BENIGN=0, DoS=1, PortScan=2)
│   ├── rf_model.joblib       # Modelo Random Forest multiclase
│   ├── scaler.joblib         # StandardScaler ajustado sin fuga de datos (fit en train)
│   ├── umbral.json           # Umbral MSE percentil 95 (0.016759)
│   └── xgb_model.json        # Modelo XGBoost multiclase
├── data/                     # Datos de prueba y exportación local (.db ignorados en Git)
│   ├── captura_prueba.pcap   # Captura de prueba (HTTP, DNS y escaneo SYN)
│   ├── flujos_prueba.csv     # Flujos extraídos de prueba
│   └── resultados_demo.csv   # Salida de validación en modo archivo
├── tests/                    # Pruebas automatizadas de integración
│   └── test_captura.py       # 5 pruebas unitarias (features, IA, SQLite WAL, correlación)
├── main.py                   # Orquestador dual (--pcap y --live con --iface/--bpf)
├── requirements.txt          # Dependencias oficiales de Python
└── README.md                 # Documentación oficial del proyecto
```

---

## 📊 4. Resultados y Evaluación Experimental

### A. Evaluación en Dataset Público (CIC-IDS2017: Friday PortScan + Wednesday DoS)
Entrenamiento balanceado sobre **558,804 flujos** (`200,000` BENIGN, `200,000` DoS, `158,804` PortScan), evaluación en **111,761 flujos de prueba** y validación *Zero-Day* con **11 muestras de Heartbleed** nunca vistas durante el entrenamiento:

| Modelo | Precisión | Recall | F1-Score | Tasa de Falsos Positivos (FPR) |
| :--- | :---: | :---: | :---: | :---: |
| **Random Forest** | **99.87%** | **99.87%** | **99.87%** | `0.29%` |
| **XGBoost Multiclase** | **99.84%** | **99.84%** | **99.84%** | `0.36%` |
| **Autoencoder PyTorch** | **90.88%** | `28.93%` | `43.89%` | `5.21%` |

* **Detección *Zero-Day* (`Heartbleed`):** **11 / 11 (100%)** detectados como anomalía por el Autoencoder sin haber visto ese ataque en entrenamiento.

### B. Evaluación con Tráfico Propio en Laboratorio Controlado (WiFi / Debian 12)
Validación en tiempo real frente a tráfico web legítimo (`curl`), escaneo de puertos (`nmap -sS -p 1-500`) e inundación controlada (`hping3 -S --flood -p 8080`) visualizada en vivo en Grafana:

| Clasificación / Motivo | Eventos Registrados (SQLite) | Descripción |
| :--- | :---: | :--- |
| **`DoS_Correlacion` + `ML_DoS`** | `2,830` (`2,827` + `3`) | Ráfagas de inundación `hping3` capturadas en vivo |
| **`PortScan_Correlacion`** | `1,712` | Barrido de puertos `nmap -sS` detectado por ventana temporal |
| **`Autoencoder_ZeroDay`** | `202` | Anomalías estadísticas por encima del umbral MSE |
| **`Normal`** | `778` | Tráfico legítimo HTTP, Grafana y red local |

---

## ⚙️ 5. Instalación y Modos de Ejecución

### Instalación rápida (Linux / Debian / Ubuntu)
```bash
git clone https://github.com/RenegdontTYPE/PROYECTO_IA.git
cd PROYECTO_IA
python3 -m venv venv
./venv/bin/pip install torch --index-url https://download.pytorch.org/whl/cpu
./venv/bin/pip install -r requirements.txt
```

### Modos de uso
```bash
# 1. Ejecutar pruebas automatizadas de integración (5 tests)
./venv/bin/python3 tests/test_captura.py

# 2. Procesar un archivo PCAP y exportar a SQLite + CSV
./venv/bin/python3 main.py --pcap data/captura_prueba.pcap

# 3. Ejecutar el sensor en tiempo real (requiere privilegios de red o AmbientCapabilities)
./venv/bin/python3 main.py --live --iface wlp2s0 --timeout 5 --bpf "ip and (tcp or udp) and not port 22"
```

---

## 👥 6. Integrantes y Asignación de Roles

* **Integrante 1 (Steven):** Modelos de Machine Learning y Deep Learning (Random Forest, XGBoost, Autoencoder en PyTorch).
* **Integrante 2:** Captura en tiempo real con Scapy, gestor de flujos 5-tupla, extracción de 15 características, correlación temporal, persistencia SQLite WAL y despliegue en servidor Debian 12.
* **Integrante 3 (Alex):** Visualización y monitoreo de alertas (prototipo Streamlit + integración hacia Grafana).

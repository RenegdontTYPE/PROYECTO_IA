# -*- coding: utf-8 -*-
"""
Script de Entrenamiento Completo Multiclase (BENIGN, DoS, PortScan + Zero-Day Autoencoder)
Proyecto 3: Sensor NIDS Embebido con Inteligencia Artificial (UNMSM)

Mejoras respecto al notebook inicial (ml/entrenar.py):
1. Integra tráfico DoS (Wednesday) junto con PortScan (Friday) de CIC-IDS2017.
2. Elimina fuga de datos (data leakage): divide train/test ANTES de ajustar StandardScaler.
3. Calcula umbral del Autoencoder con percentil 95 sobre tráfico benigno real.
4. Evalúa detección Zero-Day usando las muestras de Heartbleed nunca vistas por RF/XGB.
5. Calcula métricas multiclase y guarda matriz de confusión usando solo matplotlib.
"""

import json
import os
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")  # Modo sin ventana gráfica para servidores y terminales
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.optim as optim
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

# Rutas principales del proyecto
BASE_DIR = Path(__file__).resolve().parent.parent
DIR_DATASETS = BASE_DIR / "datasets"
DIR_MODELS = BASE_DIR / "models"
DIR_ML = BASE_DIR / "ml"

FEATURES_CLAVE = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Average Packet Size",
]

MAPEO_DOS = {
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
}


class Autoencoder(nn.Module):
    """Arquitectura simétrica 15 -> 12 -> 8 -> 12 -> 15 compatible con ml/inferencia.py."""

    def __init__(self, input_dim: int):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 12),
            nn.ReLU(True),
            nn.Linear(12, 8),
            nn.ReLU(True),
        )
        self.decoder = nn.Sequential(
            nn.Linear(8, 12),
            nn.ReLU(True),
            nn.Linear(12, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


def cargar_y_limpiar_datasets() -> tuple[pd.DataFrame, pd.DataFrame]:
    """Carga Friday (PortScan) y Wednesday (DoS), limpia valores inválidos y separa Zero-Day."""
    archivos = [
        DIR_DATASETS / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        DIR_DATASETS / "Wednesday-workingHours.pcap_ISCX.csv",
    ]
    columnas_necesarias = set(FEATURES_CLAVE + ["Label"])

    partes = []
    for ruta in archivos:
        if not ruta.exists():
            raise FileNotFoundError(f"No se encontró el dataset requerido: {ruta}")
        print(f"[+] Cargando {ruta.name}...")
        df_tmp = pd.read_csv(ruta, usecols=lambda c: c.strip() in columnas_necesarias)
        df_tmp.columns = df_tmp.columns.str.strip()
        partes.append(df_tmp)

    df = pd.concat(partes, ignore_index=True)

    # Limpieza de infinitos, nulos y valores físicos imposibles (< 0 en duraciones o tasas)
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    df = df[
        (df["Flow Duration"] >= 0)
        & (df["Flow Bytes/s"] >= 0)
        & (df["Flow Packets/s"] >= 0)
    ].copy()

    # Convertir floats a float32 para ahorrar memoria RAM
    float_cols = df.select_dtypes(include=["float64"]).columns
    df[float_cols] = df[float_cols].astype("float32")

    # Unificar variantes de DoS y separar Heartbleed para prueba Zero-Day
    df["Label"] = df["Label"].replace(MAPEO_DOS)
    df_zeroday = df[df["Label"] == "Heartbleed"].copy()
    df_supervisado = df[df["Label"].isin(["BENIGN", "DoS", "PortScan"])].copy()

    # Balanceo máximo por clase para entrenamiento ágil y sin sesgo extremo
    max_por_clase = 200_000
    grupos = []
    for etiqueta, grupo in df_supervisado.groupby("Label"):
        if len(grupo) > max_por_clase:
            grupo = grupo.sample(n=max_por_clase, random_state=42)
        grupos.append(grupo)
    df_balanceado = pd.concat(grupos, ignore_index=True).sample(frac=1.0, random_state=42)

    print("\n[+] Distribución final usada para entrenar/evaluar:")
    print(df_balanceado["Label"].value_counts().to_string())
    print(f"[+] Muestras reservadas para prueba Zero-Day (Heartbleed): {len(df_zeroday)}")
    return df_balanceado, df_zeroday


def calcular_metricas_multiclase(y_real: np.ndarray, y_pred: np.ndarray, nombre: str) -> dict:
    """Calcula precision, recall, F1 ponderados y FPR (benignos marcados como ataque)."""
    benignos_mask = y_real == 0
    fp_benignos = int(np.sum(y_pred[benignos_mask] != 0))
    total_benignos = int(np.sum(benignos_mask))
    fpr = (fp_benignos / total_benignos) if total_benignos > 0 else 0.0

    return {
        "modelo": nombre,
        "precision": round(float(precision_score(y_real, y_pred, average="weighted", zero_division=0)), 4),
        "recall": round(float(recall_score(y_real, y_pred, average="weighted", zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_real, y_pred, average="weighted", zero_division=0)), 4),
        "tasa_falsos_positivos_FPR": round(float(fpr), 4),
    }


def calcular_metricas_binarias(y_real_bin: np.ndarray, y_pred_bin: np.ndarray, nombre: str) -> dict:
    """Calcula métricas binarias (Normal=0 vs Anomalía=1) para el Autoencoder."""
    tn, fp, fn, tp = confusion_matrix(y_real_bin, y_pred_bin, labels=[0, 1]).ravel()
    fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "modelo": nombre,
        "precision": round(float(precision_score(y_real_bin, y_pred_bin, zero_division=0)), 4),
        "recall": round(float(recall_score(y_real_bin, y_pred_bin, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_real_bin, y_pred_bin, zero_division=0)), 4),
        "tasa_falsos_positivos_FPR": round(float(fpr), 4),
    }


def main() -> None:
    os.makedirs(DIR_MODELS, exist_ok=True)
    os.makedirs(DIR_ML, exist_ok=True)

    df, df_zeroday = cargar_y_limpiar_datasets()
    X = df[FEATURES_CLAVE].values
    y_texto = df["Label"].values

    # Codificar etiquetas alfabéticamente: BENIGN -> 0, DoS -> 1, PortScan -> 2
    encoder = LabelEncoder()
    y_encoded = encoder.fit_transform(y_texto)
    assert list(encoder.classes_) == ["BENIGN", "DoS", "PortScan"], (
        f"Orden inesperado de clases: {encoder.classes_}"
    )
    joblib.dump(encoder, DIR_MODELS / "label_encoder.joblib")

    # División 80/20 ANTES de escalar para evitar fuga de datos (data leakage)
    X_train_raw, X_test_raw, y_train, y_test = train_test_split(
        X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded
    )

    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train_raw)
    X_test = scaler.transform(X_test_raw)
    joblib.dump(scaler, DIR_MODELS / "scaler.joblib")

    print(f"\n[+] Datos divididos -> Entrenamiento: {len(X_train)} | Prueba: {len(X_test)}")

    # 1. Random Forest
    print("\n[+] Entrenando Random Forest (100 árboles)...")
    rf_model = RandomForestClassifier(
        n_estimators=100, max_depth=15, random_state=42, n_jobs=-1
    )
    rf_model.fit(X_train, y_train)
    rf_preds = rf_model.predict(X_test)
    print("\n--- Resultados Random Forest ---")
    print(classification_report(y_test, rf_preds, target_names=encoder.classes_, digits=4))
    joblib.dump(rf_model, DIR_MODELS / "rf_model.joblib")

    # 2. XGBoost
    print("[+] Entrenando XGBoost Multiclase...")
    xgb_model = XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.1,
        random_state=42,
        eval_metric="mlogloss",
        n_jobs=-1,
    )
    xgb_model.fit(X_train, y_train)
    xgb_preds = xgb_model.predict(X_test)
    print("\n--- Resultados XGBoost ---")
    print(classification_report(y_test, xgb_preds, target_names=encoder.classes_, digits=4))
    xgb_model.save_model(DIR_MODELS / "xgb_model.json")

    # 3. Autoencoder PyTorch (entrenado SOLO con tráfico BENIGN = 0)
    print("[+] Entrenando Autoencoder PyTorch solo con tráfico BENIGN...")
    torch.manual_seed(42)
    X_train_benign = X_train[y_train == 0]
    tensor_train_normal = torch.tensor(X_train_benign, dtype=torch.float32)
    tensor_test = torch.tensor(X_test, dtype=torch.float32)

    modelo_ae = Autoencoder(len(FEATURES_CLAVE))
    criterion = nn.MSELoss()
    optimizer = optim.Adam(modelo_ae.parameters(), lr=0.005)
    dataset = torch.utils.data.TensorDataset(tensor_train_normal, tensor_train_normal)
    dataloader = torch.utils.data.DataLoader(dataset, batch_size=512, shuffle=True)

    epochs = 40
    modelo_ae.train()
    for epoch in range(epochs):
        loss_total = 0.0
        for inputs, _ in dataloader:
            optimizer.zero_grad()
            outputs = modelo_ae(inputs)
            loss = criterion(outputs, inputs)
            loss.backward()
            optimizer.step()
            loss_total += loss.item()
        if (epoch + 1) % 10 == 0:
            print(f"    Epoch [{epoch+1}/{epochs}], Loss: {loss_total/len(dataloader):.6f}")

    modelo_ae.eval()
    with torch.no_grad():
        rec_normal = modelo_ae(tensor_train_normal)
        mse_normal = torch.mean((tensor_train_normal - rec_normal) ** 2, dim=1).numpy()

    # Umbral en el percentil 95 del error benigno (robusto frente a valores extremos)
    umbral = float(np.percentile(mse_normal, 95))
    print(f"[+] Umbral MSE (Percentil 95 benigno) definido en: {umbral:.6f}")

    with torch.no_grad():
        rec_test = modelo_ae(tensor_test)
        mse_test = torch.mean((tensor_test - rec_test) ** 2, dim=1).numpy()

    y_test_bin = (y_test != 0).astype(int)
    predicciones_ae = (mse_test > umbral).astype(int)
    print("\n--- Resultados Autoencoder (Normal=0 vs Ataque=1) ---")
    print(classification_report(y_test_bin, predicciones_ae, target_names=["Normal", "Anomalía"], digits=4))

    # Prueba Zero-Day con Heartbleed
    zeroday_detectados = 0
    if len(df_zeroday) > 0:
        X_zd = scaler.transform(df_zeroday[FEATURES_CLAVE].values)
        with torch.no_grad():
            t_zd = torch.tensor(X_zd, dtype=torch.float32)
            mse_zd = torch.mean((t_zd - modelo_ae(t_zd)) ** 2, dim=1).numpy()
        zeroday_detectados = int(np.sum(mse_zd > umbral))
        print(f"[+] Prueba Zero-Day (Heartbleed): {zeroday_detectados}/{len(df_zeroday)} detectados como anomalía.")

    torch.save(modelo_ae.state_dict(), DIR_MODELS / "autoencoder.pth")
    with open(DIR_MODELS / "umbral.json", "w", encoding="utf-8") as f:
        json.dump({"umbral_mse": umbral, "caracteristicas": FEATURES_CLAVE}, f)

    with open(DIR_MODELS / "features.json", "w", encoding="utf-8") as f:
        json.dump({"caracteristicas_esperadas": FEATURES_CLAVE}, f, indent=4)

    # 4. Guardar métricas y matriz de confusión
    metricas = [
        calcular_metricas_multiclase(y_test, rf_preds, "Random Forest"),
        calcular_metricas_multiclase(y_test, xgb_preds, "XGBoost"),
        calcular_metricas_binarias(y_test_bin, predicciones_ae, "Autoencoder PyTorch"),
    ]
    with open(DIR_ML / "metricas.json", "w", encoding="utf-8") as f:
        json.dump(metricas, f, indent=4)

    fig, axes = plt.subplots(1, 3, figsize=(18, 5))
    ConfusionMatrixDisplay(
        confusion_matrix(y_test, rf_preds), display_labels=encoder.classes_
    ).plot(ax=axes[0], cmap="Blues", colorbar=False)
    axes[0].set_title("Random Forest")

    ConfusionMatrixDisplay(
        confusion_matrix(y_test, xgb_preds), display_labels=encoder.classes_
    ).plot(ax=axes[1], cmap="Greens", colorbar=False)
    axes[1].set_title("XGBoost")

    ConfusionMatrixDisplay(
        confusion_matrix(y_test_bin, predicciones_ae), display_labels=["Normal", "Anomalía"]
    ).plot(ax=axes[2], cmap="Reds", colorbar=False)
    axes[2].set_title("Autoencoder (Anomalías)")

    plt.tight_layout()
    plt.savefig(DIR_ML / "matriz_confusion.png", dpi=200)
    plt.close(fig)

    print("\n[✓] ¡Entrenamiento completado! Modelos, métricas y matriz guardados.")


if __name__ == "__main__":
    main()

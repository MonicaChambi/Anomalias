"""
Script ETL de ejemplo CON anomalías deliberadas.
Úsalo como entrada de prueba para detector.py.
"""

import os
from datetime import datetime, date

# ---- R08: Wildcard import ----
from pandas import *


# ---- R01: Credencial quemada ----
password = "SuperSecreta123"
api_key = "token_abc123xyz"


def conectar_bd():
    # ---- R07: os.environ sin .get() ----
    servidor = os.environ["DB_SERVER"]
    usuario = os.environ["DB_USER"]

    # ---- R06: SQL construido con interpolación ----
    tabla = "ventas"
    query = f"SELECT * FROM {tabla} WHERE activo = 1"

    # ---- R06: SQL construido con concatenación ----
    filtro = "2024-01-01"
    query2 = "SELECT id FROM pedidos WHERE fecha > " + filtro

    return servidor, usuario, query, query2


def procesar_archivo():
    # ---- R09: open() sin encoding ----
    with open("datos.csv") as f:
        contenido = f.read()

    return contenido


def generar_timestamp():
    # ---- R10: datetime naive sin zona horaria ----
    ahora = datetime.now()
    hoy = date.today()
    return ahora, hoy


def pipeline_principal(df):
    # ---- R04: print en lugar de logging ----
    print("Iniciando pipeline ETL...")

    # ---- R05: Deuda técnica ----
    # TODO: reemplazar este bucle con una operación vectorizada
    # FIXME: el filtro de nulos no funciona con strings vacíos

    resultados = []
    for i in range(len(df)):
        fila = df.iloc[i]
        if fila["activo"]:
            for col in fila.index:
                if fila[col] is not None:
                    for tipo in ["A", "B"]:
                        if tipo == fila["categoria"]:
                            for umbral in [10, 20, 50]:
                                # ---- R03: exceso de indentación (5 niveles) ----
                                if fila["valor"] > umbral:
                                    resultados.append(fila["valor"])

    # ---- R02: naked except ----
    try:
        pass
    except:
        pass

    print("Pipeline finalizado.")
    return resultados

"""
Orquestador de análisis de anomalías para directorios completos.

Escanea recursivamente todos los archivos .py de un directorio
y consolida los resultados en una única estructura de datos.
"""

import sys
from collections import Counter
from pathlib import Path
from typing import List

from detector import ResultadoAnalisis, analizar_archivo, imprimir_reporte


def escanear_directorio(ruta_dir: str) -> List[ResultadoAnalisis]:
    """
    Escanea recursivamente ruta_dir buscando archivos .py y los analiza.

    Retorna una lista de ResultadoAnalisis (uno por archivo procesado).
    Los archivos que no se puedan leer emiten una advertencia y se omiten.
    """
    directorio = Path(ruta_dir)
    if not directorio.is_dir():
        raise ValueError(f"La ruta '{ruta_dir}' no es un directorio válido.")

    archivos_py = sorted(directorio.rglob("*.py"))
    resultados: List[ResultadoAnalisis] = []

    for archivo in archivos_py:
        try:
            resultado = analizar_archivo(str(archivo))
            resultados.append(resultado)
        except UnicodeDecodeError as exc:
            print(f"[ADVERTENCIA] Encoding no reconocido en '{archivo}': {exc}")
        except PermissionError as exc:
            print(f"[ADVERTENCIA] Sin permisos para leer '{archivo}': {exc}")
        except OSError as exc:
            print(f"[ADVERTENCIA] Error de E/S al leer '{archivo}': {exc}")

    return resultados


def imprimir_reporte_consolidado(resultados: List[ResultadoAnalisis], ruta_dir: str) -> None:
    """Imprime el reporte individual de cada archivo y un resumen ejecutivo final."""
    separador_grueso = "=" * 70
    separador_fino = "-" * 70

    print(separador_grueso)
    print(f"ANÁLISIS DE DIRECTORIO — {ruta_dir}")
    print(f"Archivos analizados : {len(resultados)}")
    print(separador_grueso)

    archivos_con_anomalias = [r for r in resultados if r.total > 0]

    if not archivos_con_anomalias:
        print("\nNingún archivo presentó anomalías.")
    else:
        for resultado in archivos_con_anomalias:
            imprimir_reporte(resultado)
            print()

    # Resumen ejecutivo
    print(separador_fino)
    print("RESUMEN EJECUTIVO")
    print(separador_fino)

    total_anomalias = sum(r.total for r in resultados)
    conteo_severidad: Counter = Counter()
    for resultado in resultados:
        for anomalia in resultado.anomalias:
            conteo_severidad[anomalia.severidad] += 1

    print(f"Archivos analizados    : {len(resultados)}")
    print(f"Archivos con anomalías : {len(archivos_con_anomalias)}")
    print(f"Total anomalías        : {total_anomalias}")
    print()

    for sev in ("ALTA", "MEDIA-ALTA", "MEDIA", "BAJA"):
        cantidad = conteo_severidad.get(sev, 0)
        if cantidad:
            print(f"  {sev:<12}: {cantidad}")

    print(separador_fino)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python orquestador.py <ruta_directorio>")
        sys.exit(1)

    ruta = sys.argv[1]
    try:
        resultados = escanear_directorio(ruta)
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        sys.exit(1)

    imprimir_reporte_consolidado(resultados, ruta)

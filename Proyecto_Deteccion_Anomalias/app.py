"""
Interfaz web de la Herramienta de Detección de Anomalías en Código.

Punto de entrada Streamlit — lanzar con: streamlit run app.py
"""

import csv
import io
import streamlit as st
from collections import Counter
from pathlib import Path
from typing import List, Tuple

from detector import ResultadoAnalisis, analizar_lineas


# ---------------------------------------------------------------------------
# Configuración de página (debe ser la primera llamada a Streamlit)
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="Detector de Anomalías",
    page_icon="🔍",
    layout="wide",
)

_ORDEN_SEVERIDAD = {"ALTA": 0, "MEDIA-ALTA": 1, "MEDIA": 2, "BAJA": 3}
_SEVERIDADES = ["ALTA", "MEDIA-ALTA", "MEDIA", "BAJA"]


# ---------------------------------------------------------------------------
# Helpers de datos
# ---------------------------------------------------------------------------

def _construir_tabla_global(resultados: List[ResultadoAnalisis]) -> list[dict]:
    """Aplana todos los ResultadoAnalisis en una lista de dicts ordenada por severidad."""
    filas = []
    for resultado in resultados:
        nombre = Path(resultado.archivo).name
        for a in resultado.anomalias:
            filas.append({
                "Archivo": nombre,
                "Línea": a.linea,
                "Severidad": a.severidad,
                "Regla": a.regla,
                "Descripción": a.descripcion,
            })
    filas.sort(key=lambda f: (_ORDEN_SEVERIDAD.get(f["Severidad"], 9), f["Archivo"], f["Línea"]))
    return filas


def _a_csv(filas: list[dict]) -> bytes:
    """Convierte una lista de dicts a bytes CSV con BOM UTF-8 (compatible con Excel)."""
    if not filas:
        return b""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=filas[0].keys())
    writer.writeheader()
    writer.writerows(filas)
    return buf.getvalue().encode("utf-8-sig")


# ---------------------------------------------------------------------------
# Renderizadores de pestañas
# ---------------------------------------------------------------------------

def _renderizar_tab_global(filas_globales: list[dict]) -> None:
    """Pestaña Vista Global: multiselect + tabla consolidada + exportación CSV."""
    seleccion = st.multiselect(
        "Filtrar por Severidad",
        options=_SEVERIDADES,
        default=_SEVERIDADES,
    )

    filas_filtradas = [f for f in filas_globales if f["Severidad"] in seleccion]

    st.caption(f"{len(filas_filtradas)} anomalía(s) mostradas")

    st.dataframe(filas_filtradas, use_container_width=True, hide_index=True)

    st.download_button(
        label="⬇️ Descargar CSV",
        data=_a_csv(filas_filtradas),
        file_name="anomalias.csv",
        mime="text/csv",
        disabled=not filas_filtradas,
    )


def _renderizar_tab_archivo(resultados: List[ResultadoAnalisis]) -> None:
    """Pestaña Vista por Archivo: un expander con tabla por cada archivo con anomalías."""
    for resultado in resultados:
        if resultado.total == 0:
            continue

        nombre = Path(resultado.archivo).name
        with st.expander(f"📄 {nombre}  —  {resultado.total} anomalía(s)", expanded=False):
            anomalias_ordenadas = sorted(
                resultado.anomalias,
                key=lambda a: (_ORDEN_SEVERIDAD.get(a.severidad, 9), a.linea),
            )
            filas = [
                {
                    "Línea": a.linea,
                    "Severidad": a.severidad,
                    "Regla": a.regla,
                    "Descripción": a.descripcion,
                    "Código": a.contenido.strip(),
                }
                for a in anomalias_ordenadas
            ]
            st.dataframe(filas, use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# Secciones de la UI
# ---------------------------------------------------------------------------

def _encabezado() -> None:
    st.title("🔍 Herramienta de Detección de Anomalías en Código")
    st.caption("Análisis estático de scripts Python orientados a backend y ETL")
    st.divider()


def _seccion_input() -> Tuple[List[object], bool, int]:
    uploaded = st.file_uploader(
        "📁 Seleccionar archivos Python",
        type=["py"],
        accept_multiple_files=True,
    )
    es_valida = bool(uploaded)
    n_archivos = len(uploaded) if uploaded else 0
    if uploaded:
        st.success(f"✅ **{n_archivos}** archivo(s) `.py` seleccionado(s) y listos para analizar.")
    return uploaded or [], es_valida, n_archivos


def _seccion_resultados(resultados: List[ResultadoAnalisis]) -> None:
    """Renderiza el banner de métricas y el dashboard de dos pestañas."""
    st.subheader("📊 Resultados del Análisis")

    archivos_con_anomalias = [r for r in resultados if r.total > 0]
    total_anomalias = sum(r.total for r in resultados)

    conteo = Counter()
    for resultado in resultados:
        for anomalia in resultado.anomalias:
            conteo[anomalia.severidad] += 1

    # Banner de métricas
    col1, col2, col3, col4, col5, col6 = st.columns(6)
    col1.metric("Archivos analizados", len(resultados))
    col2.metric("Con anomalías", len(archivos_con_anomalias))
    col3.metric("🔴 ALTA", conteo.get("ALTA", 0))
    col4.metric("🟠 MEDIA-ALTA", conteo.get("MEDIA-ALTA", 0))
    col5.metric("🟡 MEDIA", conteo.get("MEDIA", 0))
    col6.metric("🟢 BAJA", conteo.get("BAJA", 0))

    st.divider()

    if total_anomalias == 0:
        st.success("✅ Ningún archivo presentó anomalías. ¡Código limpio!")
        return

    filas_globales = _construir_tabla_global(resultados)

    tab_global, tab_archivo = st.tabs(["🌐 Vista Global", "📁 Vista por Archivo"])

    with tab_global:
        _renderizar_tab_global(filas_globales)

    with tab_archivo:
        _renderizar_tab_archivo(resultados)


# ---------------------------------------------------------------------------
# Punto de entrada principal
# ---------------------------------------------------------------------------

def main() -> None:
    _encabezado()

    uploaded, es_valida, n_archivos = _seccion_input()

    st.write("")

    boton_activo = es_valida and n_archivos > 0
    if st.button("🚀 Iniciar Análisis", type="primary", disabled=not boton_activo):
        with st.spinner(f"Analizando {n_archivos} archivo(s)… por favor espera."):
            resultados = []
            for f in uploaded:
                raw = f.read()
                try:
                    texto = raw.decode("utf-8")
                except UnicodeDecodeError:
                    texto = raw.decode("latin-1")
                lineas = texto.splitlines(keepends=True)
                resultados.append(analizar_lineas(f.name, lineas))
        st.session_state["resultados"] = resultados
        st.session_state["archivos_analizados"] = n_archivos

    if "resultados" in st.session_state:
        st.divider()
        n = st.session_state.get("archivos_analizados", 0)
        st.caption(f"Mostrando resultados para **{n}** archivo(s) analizados.")
        _seccion_resultados(st.session_state["resultados"])


if __name__ == "__main__":
    main()

"""
Motor de Detección de Anomalías para scripts Python de backend/ETL.

Analiza código fuente como texto plano (línea por línea).
No usa ast, no importa el código analizado, solo regex y métricas de texto.
"""

import re
from dataclasses import dataclass, field
from typing import List


# ---------------------------------------------------------------------------
# Modelo de datos
# ---------------------------------------------------------------------------

@dataclass
class Anomalia:
    regla: str
    severidad: str      # "ALTA", "MEDIA-ALTA", "MEDIA", "BAJA"
    linea: int
    contenido: str
    descripcion: str


@dataclass
class ResultadoAnalisis:
    archivo: str
    anomalias: List[Anomalia] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.anomalias)

    def por_severidad(self, severidad: str) -> List[Anomalia]:
        return [a for a in self.anomalias if a.severidad == severidad]


# ---------------------------------------------------------------------------
# Patrones compilados
# ---------------------------------------------------------------------------

# Regla 1 — Credenciales quemadas (hardcoded passwords / tokens)
_RE_CREDENCIAL = re.compile(
    r'(?i)(password|passwd|pwd|secret|token|api_key|auth_key|access_key)'
    r'\s*=\s*["\'][^"\']{4,}["\']'
)

# Regla 2 — Bloque except silencioso (naked except / bare except)
_RE_NAKED_EXCEPT = re.compile(r'^\s*except\s*:\s*(#.*)?$')

# Regla 3 — Exceso de indentación (más de 4 niveles, asumiendo 4 espacios/nivel)
_NIVEL_INDENTACION_MAXIMO = 4
_ESPACIOS_POR_NIVEL = 4

# Regla 4 — print() en lugar de logging
_RE_PRINT = re.compile(r'^\s*print\s*\(')

# Regla 5 — Comentarios de deuda técnica
_RE_DEUDA_TECNICA = re.compile(r'#\s*(TODO|FIXME|HACK|XXX|BUG|NOQA)\b', re.IGNORECASE)

# Regla 6 — SQL construido con interpolación o concatenación de strings
_KEYWORDS_SQL = r'(SELECT|INSERT|UPDATE|DELETE|EXEC|MERGE|TRUNCATE)'
_RE_SQL_INTERPOLACION = re.compile(
    _KEYWORDS_SQL + r'.{0,120}(%\s*\(|\.format\s*\()'
    r'|'
    r'f["\'].{0,120}' + _KEYWORDS_SQL,
    re.IGNORECASE,
)
_RE_SQL_CONCATENACION = re.compile(
    r'(?i)(SELECT|INSERT|UPDATE|DELETE|EXEC).{0,80}\+\s*\w+'
)

# Regla 7 — Acceso directo a os.environ sin .get()
_RE_ENVIRON_DIRECTO = re.compile(r'\bos\.environ\s*\[.+?\]')

# Regla 8 — Importaciones comodín (wildcard imports)
_RE_WILDCARD_IMPORT = re.compile(r'^\s*from\s+[\w.]+\s+import\s+\*\s*(#.*)?$')

# Regla 9 — open() sin parámetro encoding
_RE_OPEN_CALL = re.compile(r'\bopen\s*\([^)]+\)')
# Modos binarios no requieren encoding (rb, wb, ab, r+b, w+b, etc.)
_RE_MODO_BINARIO = re.compile(r'["\'][rwab+]*b[rwab+]*["\']')

# Regla 10 — datetime.now() / date.today() sin zona horaria
# Lookbehind negativo para evitar falsos positivos con atributos (objeto.date.today())
_RE_DATETIME_NAIVE = re.compile(
    r'\bdatetime\.now\(\s*\)'
    r'|(?<![.\w])date\.today\(\s*\)'
    r'|\bdatetime\.datetime\.now\(\s*\)'
)

# Regla 11 — assert en código de producción
_RE_ASSERT = re.compile(r'^\s*assert\s+')

# Regla 12 — Argumento mutable por defecto en definición de función
_RE_MUTABLE_DEFAULT = re.compile(
    r'def\s+\w+\s*\([^)]*=\s*(\[\s*\]|\{\s*\})\s*[,)]'
)

# Regla 13 — iterrows() de Pandas (anti-patrón ETL)
_RE_ITERROWS = re.compile(r'\.iterrows\(\s*\)')


# ---------------------------------------------------------------------------
# Helper de pre-filtrado
# ---------------------------------------------------------------------------

def _es_comentario(linea: str) -> bool:
    """True si la línea es un comentario puro (el primer carácter no-espacio es '#')."""
    return linea.lstrip().startswith('#')


# ---------------------------------------------------------------------------
# Funciones de detección (una por regla)
# ---------------------------------------------------------------------------

def _detectar_credencial(numero: int, linea: str) -> Anomalia | None:
    if _es_comentario(linea):
        return None
    if _RE_CREDENCIAL.search(linea):
        return Anomalia(
            regla="R01-CredencialQuemada",
            severidad="ALTA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion="Credencial o token con valor literal quemado en el código.",
        )
    return None


def _detectar_naked_except(numero: int, linea: str) -> Anomalia | None:
    if _RE_NAKED_EXCEPT.match(linea):
        return Anomalia(
            regla="R02-NakedExcept",
            severidad="ALTA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion="Bloque 'except:' sin tipo de excepción captura y silencia cualquier error.",
        )
    return None


def _detectar_exceso_indentacion(numero: int, linea: str) -> Anomalia | None:
    if not linea.strip():
        return None
    espacios_iniciales = len(linea) - len(linea.lstrip(' '))
    nivel = espacios_iniciales // _ESPACIOS_POR_NIVEL
    if nivel > _NIVEL_INDENTACION_MAXIMO:
        return Anomalia(
            regla="R03-ExcesoIndentacion",
            severidad="MEDIA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion=f"Nivel de indentación {nivel} supera el máximo recomendado de {_NIVEL_INDENTACION_MAXIMO}.",
        )
    return None


def _detectar_print(numero: int, linea: str) -> Anomalia | None:
    if _RE_PRINT.match(linea):
        return Anomalia(
            regla="R04-PrintEnLugarDeLogging",
            severidad="BAJA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion="Uso de print() en código de producción; preferir el módulo logging.",
        )
    return None


def _detectar_deuda_tecnica(numero: int, linea: str) -> Anomalia | None:
    match = _RE_DEUDA_TECNICA.search(linea)
    if match:
        etiqueta = match.group(1).upper()
        return Anomalia(
            regla="R05-DeudaTecnica",
            severidad="BAJA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion=f"Comentario de deuda técnica '{etiqueta}' encontrado.",
        )
    return None


def _detectar_sql_interpolado(numero: int, linea: str) -> Anomalia | None:
    if _es_comentario(linea):
        return None
    if _RE_SQL_INTERPOLACION.search(linea) or _RE_SQL_CONCATENACION.search(linea):
        return Anomalia(
            regla="R06-SQLInterpolado",
            severidad="ALTA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion=(
                "Query SQL construido con interpolación o concatenación de strings. "
                "Usar parámetros preparados (parameterized queries)."
            ),
        )
    return None


def _detectar_environ_directo(numero: int, linea: str) -> Anomalia | None:
    if _es_comentario(linea):
        return None
    if _RE_ENVIRON_DIRECTO.search(linea):
        return Anomalia(
            regla="R07-EnvironDirecto",
            severidad="MEDIA-ALTA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion=(
                "Acceso a os.environ['VAR'] lanza KeyError si la variable no existe. "
                "Usar os.environ.get('VAR') o os.getenv('VAR')."
            ),
        )
    return None


def _detectar_wildcard_import(numero: int, linea: str) -> Anomalia | None:
    if _RE_WILDCARD_IMPORT.match(linea):
        return Anomalia(
            regla="R08-WildcardImport",
            severidad="MEDIA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion=(
                "Importación comodín 'from X import *' contamina el namespace "
                "y oculta dependencias explícitas."
            ),
        )
    return None


def _detectar_open_sin_encoding(numero: int, linea: str) -> Anomalia | None:
    match = _RE_OPEN_CALL.search(linea)
    if not match:
        return None
    fragmento = match.group(0)
    if "encoding" in fragmento:
        return None
    if _RE_MODO_BINARIO.search(fragmento):
        return None
    return Anomalia(
        regla="R09-OpenSinEncoding",
        severidad="MEDIA",
        linea=numero,
        contenido=linea.rstrip(),
        descripcion=(
            "open() sin parámetro 'encoding' usa el encoding del SO, "
            "causando errores o corrupción en entornos distintos."
        ),
    )


def _detectar_datetime_naive(numero: int, linea: str) -> Anomalia | None:
    if _RE_DATETIME_NAIVE.search(linea):
        return Anomalia(
            regla="R10-DatetimeNaive",
            severidad="MEDIA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion=(
                "datetime.now() / date.today() produce un timestamp sin zona horaria. "
                "Usar datetime.now(timezone.utc) o datetime.now(pytz.utc)."
            ),
        )
    return None


def _detectar_assert(numero: int, linea: str) -> Anomalia | None:
    if _RE_ASSERT.match(linea):
        return Anomalia(
            regla="R11-AssertEnProduccion",
            severidad="MEDIA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion=(
                "assert se desactiva con el flag -O de Python. "
                "Usar raise ValueError o raise AssertionError explícitos para validación en producción."
            ),
        )
    return None


def _detectar_mutable_default(numero: int, linea: str) -> Anomalia | None:
    if _RE_MUTABLE_DEFAULT.search(linea):
        return Anomalia(
            regla="R12-MutableDefaultArg",
            severidad="ALTA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion=(
                "Argumento mutable por defecto ([] o {}) compartido entre todas las llamadas. "
                "Usar None como default y asignar el mutable dentro de la función."
            ),
        )
    return None


def _detectar_iterrows(numero: int, linea: str) -> Anomalia | None:
    if _RE_ITERROWS.search(linea):
        return Anomalia(
            regla="R13-IterrowsPandas",
            severidad="MEDIA",
            linea=numero,
            contenido=linea.rstrip(),
            descripcion=(
                "iterrows() itera fila a fila con overhead de Python puro, "
                "siendo hasta 100x más lento que operaciones vectorizadas. "
                "Preferir itertuples(), apply() o acceso directo por columna."
            ),
        )
    return None


# ---------------------------------------------------------------------------
# Pipeline de reglas — orden de aplicación
# ---------------------------------------------------------------------------

_REGLAS = [
    _detectar_credencial,
    _detectar_naked_except,
    _detectar_exceso_indentacion,
    _detectar_print,
    _detectar_deuda_tecnica,
    _detectar_sql_interpolado,
    _detectar_environ_directo,
    _detectar_wildcard_import,
    _detectar_open_sin_encoding,
    _detectar_datetime_naive,
    _detectar_assert,
    _detectar_mutable_default,
    _detectar_iterrows,
]


# ---------------------------------------------------------------------------
# Punto de entrada principal
# ---------------------------------------------------------------------------

def analizar_lineas(archivo_nombre: str, lineas: List[str]) -> ResultadoAnalisis:
    """Analiza una lista de líneas (en memoria) aplicando todas las reglas."""
    resultado = ResultadoAnalisis(archivo=archivo_nombre)
    for numero, linea in enumerate(lineas, start=1):
        for regla in _REGLAS:
            anomalia = regla(numero, linea)
            if anomalia:
                resultado.anomalias.append(anomalia)
    return resultado


def analizar_archivo(ruta: str) -> ResultadoAnalisis:
    """Lee el archivo línea por línea y aplica todas las reglas de detección."""
    try:
        with open(ruta, encoding="utf-8") as f:
            lineas = f.readlines()
    except UnicodeDecodeError:
        with open(ruta, encoding="latin-1") as f:
            lineas = f.readlines()
    return analizar_lineas(ruta, lineas)


def imprimir_reporte(resultado: ResultadoAnalisis) -> None:
    """Imprime el reporte de anomalías en consola con formato legible."""
    separador = "=" * 70
    print(separador)
    print(f"REPORTE DE ANOMALÍAS — {resultado.archivo}")
    print(separador)

    if not resultado.anomalias:
        print("Sin anomalías detectadas.")
        print(separador)
        return

    orden_severidad = {"ALTA": 0, "MEDIA-ALTA": 1, "MEDIA": 2, "BAJA": 3}
    anomalias_ordenadas = sorted(
        resultado.anomalias,
        key=lambda a: (orden_severidad.get(a.severidad, 9), a.linea),
    )

    for a in anomalias_ordenadas:
        print(f"\n[{a.severidad}] {a.regla}  —  Línea {a.linea}")
        print(f"  Descripción : {a.descripcion}")
        print(f"  Código      : {a.contenido.strip()}")

    print(f"\n{separador}")
    print(f"Total anomalías : {resultado.total}")
    for sev in ("ALTA", "MEDIA-ALTA", "MEDIA", "BAJA"):
        cantidad = len(resultado.por_severidad(sev))
        if cantidad:
            print(f"  {sev:<12}: {cantidad}")
    print(separador)


# ---------------------------------------------------------------------------
# CLI mínimo
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Uso: python detector.py <ruta_script.py>")
        sys.exit(1)

    ruta = sys.argv[1]
    resultado = analizar_archivo(ruta)
    imprimir_reporte(resultado)

# Detector de Anomalías en Código Python

Herramienta de análisis estático para detectar malas prácticas, vulnerabilidades y deuda técnica en scripts Python orientados a backend y ETL.

## ¿Qué hace?

Analiza archivos `.py` línea por línea (sin ejecutarlos) buscando 13 tipos de anomalías:

| Regla | Severidad | Descripción |
|-------|-----------|-------------|
| R01 - CredencialQuemada | ALTA | Password, token o API key con valor literal en el código |
| R02 - NakedExcept | ALTA | `except:` sin tipo de excepción |
| R03 - ExcesoIndentacion | MEDIA | Más de 4 niveles de indentación |
| R04 - PrintEnLugarDeLogging | BAJA | `print()` en lugar de `logging` |
| R05 - DeudaTecnica | BAJA | Comentarios `TODO`, `FIXME`, `HACK`, etc. |
| R06 - SQLInterpolado | ALTA | Query SQL construido con f-strings o concatenación |
| R07 - EnvironDirecto | MEDIA-ALTA | `os.environ["VAR"]` sin `.get()` |
| R08 - WildcardImport | MEDIA | `from X import *` |
| R09 - OpenSinEncoding | MEDIA | `open()` sin parámetro `encoding` |
| R10 - DatetimeNaive | MEDIA | `datetime.now()` sin zona horaria |
| R11 - AssertEnProduccion | MEDIA | `assert` en código de producción |
| R12 - MutableDefaultArg | ALTA | Lista o diccionario como default en argumento |
| R13 - IterrowsPandas | MEDIA | `.iterrows()` en Pandas (anti-patrón ETL) |

## Criterios de detección

Cada regla utiliza **expresiones regulares (regex)** compiladas con `re.compile()` para detectar patrones en el código fuente línea por línea. No se utiliza AST (árbol sintáctico) ni se ejecuta el código analizado.

El motor funciona así:

1. Lee el archivo como texto plano
2. Itera línea por línea
3. Aplica cada regla (una función por regla) sobre la línea actual
4. Si hay coincidencia, crea un objeto `Anomalia` con: regla, severidad, línea, contenido y descripción
5. Acumula las anomalías en un `ResultadoAnalisis`
6. Las reglas se almacenan en una **lista de funciones** (`_REGLAS`) que se recorren en orden de prioridad

No se usan diccionarios de configuración para las reglas; cada regla es una función independiente con su propio patrón regex compilado, lo que permite mantener la lógica de detección encapsulada y fácil de extender.

### Criterio por regla

| Regla | Criterio de detección | ¿Por qué es una anomalía? |
|-------|----------------------|---------------------------|
| R01 | Busca asignaciones del tipo `clave = "valor_largo"` con palabras como `password`, `token`, `secret`, `api_key` | Las credenciales en código quedan expuestas en el repositorio y son robadas por bots o atacantes |
| R02 | Detecta líneas que comienzan con `except:` (sin especificar excepción) | Un `except` desnudo captura **todas** las excepciones, incluyendo `KeyboardInterrupt` y `SystemExit`, ocultando errores reales |
| R03 | Calcula espacios iniciales ÷ 4; si el resultado > 4, dispara la regla | La indentación excesiva indica lógica anidada difícil de leer y mantener (mal olor de código) |
| R04 | Detecta `print(` al inicio de la línea (ignorando espacios) | `print()` no es configurable, no soporta niveles de severidad y no permite redirección; `logging` es el estándar en producción |
| R05 | Busca comentarios que contengan `TODO`, `FIXME`, `HACK`, `XXX`, `BUG` o `NOQA` | Marca deuda técnica pendiente que suele olvidarse y acumularse |
| R06 | Dos sub-reglas: (a) keyword SQL + `%s`/`.format()`/f-string; (b) keyword SQL + concatenación con `+` | SQL interpolado es vulnerable a inyección SQL; deben usarse consultas parametrizadas |
| R07 | Busca el patrón `os.environ["..."]` (acceso con corchetes) | Si la variable de entorno no existe, lanza `KeyError`; `.get()` devuelve `None` o un valor por defecto |
| R08 | Detecta líneas que comienzan con `from X import *` | Contamina el namespace, dificulta saber de dónde viene cada símbolo y puede colisionar con nombres locales |
| R09 | Busca llamadas a `open()` y verifica que no contengan `encoding` ni modo binario (`rb`, `wb`, etc.) | Sin `encoding` explícito, el comportamiento cambia según el sistema operativo (UTF-8 en Linux/Mac vs cp1252 en Windows) |
| R10 | Detecta `datetime.now()`, `date.today()` y `datetime.datetime.now()` sin argumentos | Fechas/horas "naive" carecen de zona horaria, causando errores al trabajar con husos horarios distintos |
| R11 | Detecta `assert` al inicio de la línea | `assert` se desactiva con el flag `-O` de Python; en producción no debe usarse para validación |
| R12 | Busca `def func(..., param=[])` o `param={}` en la firma de la función | El objeto mutable se crea una sola vez y se comparte entre todas las llamadas, causando efectos colaterales |
| R13 | Detecta `.iterrows()` en cualquier parte de la línea | `iterrows()` itera fila a fila en Python puro, siendo hasta 100× más lento que operaciones vectorizadas con Pandas |

## ¿Es apto para todo tipo de organizaciones?

**Sí, con matices.** La herramienta es genérica y funciona en cualquier organización que desarrolle Python, pero su utilidad varía según el contexto:

- **Equipos pequeños / startups**: Ideal como puerta de entrada al análisis estático sin configuración compleja. Basta ejecutarlo y revisar el reporte.
- **Empresas grandes / fintech / salud**: Sirve como complemento a linters más estrictos (pylint, mypy, bandit, semgrep). Las reglas R01 (credenciales) y R06 (SQL injection) son críticas en entornos regulados (PCI-DSS, HIPAA, SOX).
- **Organizaciones no técnicas**: No aplica directamente, pero pueden usar la interfaz Streamlit para que un equipo de calidad o seguridad revise código sin tocar la terminal.
- **Limitaciones**: No reemplaza un SAST (Static Application Security Testing) completo ni una revisión humana. Detecta patrones textuales, no vulnerabilidades lógicas o de arquitectura.

Puedes extender las reglas fácilmente agregando nuevas funciones en `detector.py` y registrándolas en la lista `_REGLAS`.

## Requisitos

- Python 3.10+
- pip

## Instalación

```bash
pip install -r requirements.txt
```

## Cómo usar

### Opción 1 — Interfaz web (Streamlit)

```bash
streamlit run Proyecto_Deteccion_Anomalias/app.py
```

1. Abre http://localhost:8501
2. Selecciona los archivos `.py` a analizar con el selector nativo
3. Haz clic en **Iniciar Análisis**
4. Revisa los resultados en las pestañas *Vista Global* y *Vista por Archivo*
5. Exporta los resultados a CSV con el botón de descarga

### Opción 2 — Línea de comandos

Analizar un archivo individual:

```bash
python Proyecto_Deteccion_Anomalias/detector.py ruta/al/archivo.py
```

Analizar un directorio completo:

```bash
python Proyecto_Deteccion_Anomalias/orquestador.py ruta/al/directorio
```

## Estructura del proyecto

```
Proyecto_Deteccion_Anomalias/
├── app.py              # Interfaz web con Streamlit
├── detector.py         # Motor de detección (reglas + análisis)
├── orquestador.py      # Escaneo de directorios y reporte consolidado
├── sample_bad_etl.py   # Ejemplo con anomalías deliberadas para pruebas
requirements.txt        # Dependencias (streamlit)
```

## Tecnologías

- **Python 3** — Lenguaje principal
- **Streamlit** — Interfaz web interactiva
- **Expresiones regulares (re)** — Motor de detección de patrones

# Kali-tools

Conjunto de utilidades y herramientas orientadas a ciberseguridad defensiva (Blue Team), análisis de logs, reconocimiento y triaje asistido por IA estructurada en Python.

## Uso responsable

Este repositorio está desarrollado con fines educativos y defensivos (Blue Team). Utilizalo únicamente en entornos propios, laboratorios controlados o sistemas donde cuentes con autorización explícita.

## Estructura del repositorio

- `Kali-Tool/scanners/subdomain_finder.py`: enumeración y búsqueda de subdominios.
- `Kali-Tool/web_tools/log_analyzer.py`: análisis y procesamiento de registros web/eventos.
- `ia_integrada/`: módulo de triaje y evaluación defensiva con esquemas tipados (`esquemas.py` con `AlertaTriaje`, `evaluador.py` y `ollama.py`).

## Triaje asistido por IA y aspectos evaluados

El paquete `ia_integrada` integra clasificación y triaje estructurado de logs o hallazgos defensivos mediante **Ollama** (`qwen2.5-coder:1.5b` por defecto en `http://localhost:11434`, con acceso local en `127.0.0.1`) y validación estricta con **Pydantic** (`AlertaTriaje`).

### Aspectos analizados en cada hallazgo
- **Tipo de amenaza o evento (`tipo_ataque`):** clasifica el comportamiento detectado (por ejemplo, posible tunelización o exfiltración DNS, actividad anómala o eventos sin clasificar cuando falta contexto).
- **Nivel de severidad (`severidad`):** determina la criticidad del hallazgo (`baja`, `media`, `alta` o `crítica`).
- **Nivel de confianza (`confianza`):** asigna un valor numérico entre `0.0` y `1.0` según la fuerza de la evidencia en el log.
- **Técnica MITRE ATT&CK (`tecnica_mitre`):** vincula el patrón observado con la técnica correspondiente cuando aplica (por ejemplo, `T1048.003`), o `None` si no corresponde.
- **Síntesis y acción sugerida (`resumen` y `accion_recomendada`):** resume el evento y propone los siguientes pasos de investigación o mitigación.
- **Revisión humana (`requiere_revision_humana`):** indica si el caso requiere validación manual por parte de un analista antes de actuar.

### Normalización y resiliencia
- **Limpieza y mapeo de claves JSON:** normaliza variantes de nombres de campos devueltas por el modelo (como `tipoalerta` o `tipo_alerta`), desempaqueta estructuras anidadas y completa valores por defecto antes de validar con `AlertaTriaje`.
- **Reglas, IA y fallback seguro:** aplica primero reglas deterministas (`REGLAS_HALLAZGOS`), luego consulta a Ollama con `evaluar_hallazgo(..., usar_ia=True)` y, ante fallos de conexión, timeout o validación, cae en un fallback seguro con `requiere_revision_humana=True`.

## Historial de desarrollo

- **27 de marzo de 2026:** estructuración inicial de las utilidades `subdomain_finder.py` y `log_analyzer.py` dentro de `Kali-Tool/`.
- **30 de noviembre de 2026:** incorporación del módulo `ia_integrada` (`__init__.py`, `esquemas.py` y `evaluador.py`) para clasificación estructurada y evaluación defensiva de alertas.
- **2 de diciembre de 2026:** integración de `ClienteOllama` con `qwen2.5-coder:1.5b` por defecto, normalización de claves JSON en `clasificar_estructurado` y validación end-to-end de `evaluar_hallazgo(..., usar_ia=True)`.

## Uso rápido

1. Creá y activá un entorno virtual de Python e instalá las dependencias desde `requirements.txt` (incluyendo Pydantic para la validación de esquemas).
2. Tené Ollama corriendo en local (`http://localhost:11434`) con el modelo `qwen2.5-coder:1.5b` disponible si vas a usar triaje con IA.
3. Ejecutá los scripts desde la raíz del repositorio (`python -m ...` o importando `ia_integrada` desde tus módulos de análisis):

```powershell
python -c "from ia_integrada.evaluador import evaluar_hallazgo; res = evaluar_hallazgo('DNS TXT query 482910a8b7c6d5e4f3a2b1c0.exfil-check.example.net from 192.168.1.45', usar_ia=True); print(res.model_dump_json(indent=2))"
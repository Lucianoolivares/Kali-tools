# Kali-tools

Conjunto de utilidades y herramientas orientadas a ciberseguridad defensiva (Blue Team), análisis de logs, reconocimiento y triaje asistido por IA estructurada en Python.

Uso responsable
Este repositorio está desarrollado con fines educativos y defensivos (Blue Team). Utilizalo únicamente en entornos propios, laboratorios controlados o sistemas donde cuentes con autorización explícita.

## Estructura del repositorios

* `Kali-Tool/scanners/subdomain_finder.py`: enumeración y búsqueda de subdominios.
* `Kali-Tool/web_tools/log_analyzer.py`: análisis y procesamiento de registros web/eventos.
* `ia_integrada/`: módulo de triaje y evaluación defensiva con esquemas tipados (`esquemas.py` con `AlertaTriaje` y `evaluador.py`).

## Historial de desarrollo

* **27 de marzo de 2026:** estructuración inicial de las utilidades `subdomain_finder.py` y `log_analyzer.py` dentro de `Kali-Tool/`.
* **30 de noviembre de 2026:** incorporación del módulo `ia_integrada` (`__init__.py`, `esquemas.py` y `evaluador.py`) para clasificación estructurada y evaluación defensiva de alertas.

## Uso rápido

1. Creá y activá un entorno virtual de Python e instalá las dependencias desde `requirements.txt` (incluyendo Pydantic para la validación de esquemas).
2. Ejecutá los scripts desde la raíz del repositorio (`python -m ...` o importando `ia_integrada` desde tus módulos de análisis).
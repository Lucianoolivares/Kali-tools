# Kali-tools

Conjunto de utilidades y herramientas orientadas a ciberseguridad defensiva (Blue Team), análisis de logs, reconocimiento y triaje asistido por IA estructurada en Python.

# Estructura del repositorio

* `Kali-Tool/scanners/subdomain_finder.py`: enumeración y búsqueda de subdominios.
* `Kali-Tool/web_tools/log_analyzer.py`: análisis y procesamiento de registros web/eventos.
* `ia_integrada/`: módulo de triaje y evaluación defensiva con esquemas tipados (`esquemas.py` con `AlertaTriaje` y `evaluador.py`).

# Historial de desarrollo

* **27 de marzo de 2026:** estructuración inicial de las utilidades `subdomain_finder.py` y `log_analyzer.py` dentro de la carpeta `Kali-Tool/`.
* **30 de noviembre de 2026:** incorporación del módulo `ia_integrada` (`__init__.py`, `esquemas.py` y `evaluador.py`), vinculación del entorno local en `C:\Users\Lenovo\.gemini\antigravity\scratch\Kali-tools` con el repositorio remoto `Lucianoolivares/Kali-tools` en GitHub, configuración de identidad de Git, exclusión de `__pycache__/` y `.venv/` mediante `.gitignore` y actualización de esta documentación.

## Uso rápido y entorno

1. Activá el entorno virtual local (`.venv`) e instalá las dependencias del proyecto desde `requirements.txt` (incluyendo Pydantic para la validación de esquemas en `ia_integrada`).
2. Ejecutá las herramientas desde la raíz del repositorio manteniendo la estructura de paquetes (`python -m ...` o importando `ia_integrada` desde tus scripts).
3. Verificá siempre que `__pycache__/` y `.venv/` permanezcan ignorados en `.gitignore` antes de hacer `git add` o `git push`.
# Kali-tools

Colección de herramientas y utilidades de ciberseguridad en Python orientadas a reconocimiento defensivo, análisis de logs y triaje automatizado para operaciones Blue Team.

Uso responsable
Este repositorio está desarrollado con fines educativos y defensivos (Blue Team). Utilizalo únicamente en entornos propios, laboratorios controlados o sistemas donde cuentes con autorización explícita.

Historial y herramientas incluidas:

### 27 de marzo de 2026 — Herramientas base
* `subdomain_finder.py`: Enumeración y verificación de subdominios para tareas de reconocimiento autorizado y superficie de exposición.
* `log_analyzer.py` (en `Kali-Tool`): Análisis inicial de registros y detección de patrones sospechosos en logs.

### 30 de noviembre de 2026 — Módulo `ia_integrada`
* `ia_integrada/esquemas.py`: Esquema de validación de datos con Pydantic (`AlertaTriaje`) que estructura severidad, nivel de confianza, técnica MITRE ATT&CK, acción recomendada y activa automáticamente `requiere_revision_humana` cuando `confianza < 0.7`.
* `ia_integrada/evaluador.py`: Motor de clasificación y triaje defensivo (`evaluar_hallazgo`, `evaluar_lote`) con generación de identificadores únicos (`ALT-...`), mapeo inicial a MITRE ATT&CK y soporte preparado para integrar evaluación asistida por IA.

# Requisitos e instalación local

```bash
python -m venv .venv
# En Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# En Linux / Kali:
source .venv/bin/activate

pip install pydantic requests

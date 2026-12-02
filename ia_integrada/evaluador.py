from __future__ import annotations

import hashlib

import json
from typing import Any

from ia_integrada.ollama import ClienteOllama, ErrorOllama
from ia_integrada.esquemas import AlertaTriaje

REGLAS_HALLAZGOS: list[dict[str, Any]] = [
    {
        "claves": ("union select", "sqlmap", "or 1=1", "drop table", "sql injection"),
        "tipo_ataque": "SQL Injection",
        "severidad": "alta",
        "confianza": 0.85,
        "tecnica_mitre": "T1190",
        "accion_recomendada": (
            "Verificar consultas parametrizadas en el endpoint afectado y "
            "revisar logs de acceso y base de datos."
        ),
    },
    {
        "claves": ("<script", "onerror=", "onload=", "javascript:", "xss"),
        "tipo_ataque": "Cross-Site Scripting (XSS)",
        "severidad": "media",
        "confianza": 0.78,
        "tecnica_mitre": "T1059.007",
        "accion_recomendada": (
            "Revisar escapado/sanitización de entradas en la vista y "
            "comprobar políticas CSP del sitio."
        ),
    },
    {
        "claves": ("../", "..\\", "etc/passwd", "win.ini", "path traversal"),
        "tipo_ataque": "Path Traversal",
        "severidad": "alta",
        "confianza": 0.82,
        "tecnica_mitre": "T1083",
        "accion_recomendada": (
            "Validar y normalizar rutas de archivos en el servidor y "
            "revisar permisos del directorio web."
        ),
    },
    {
        "claves": ("failed password", "authentication failure", "401", "brute force"),
        "tipo_ataque": "Intento de autenticación fallido / Fuerza bruta",
        "severidad": "media",
        "confianza": 0.62,
        "tecnica_mitre": "T1110",
        "accion_recomendada": (
            "Correlacionar intentos por IP origen y origen del evento antes "
            "de bloquear o escalar."
        ),
    },
]


def _generar_id_alerta(texto: str) -> str:
    digest = hashlib.sha1(texto.encode("utf-8")).hexdigest()[:8].upper()
    return f"ALT-{digest}"


def evaluar_hallazgo(
    hallazgo: str,
    alerta_id: str | None = None,
    confianza_override: float | None = None,
    usar_ia: bool = True,
    cliente_ia: ClienteOllama | None = None,
) -> AlertaTriaje:
    """Evalúa un log o hallazgo defensivo y devuelve un esquema AlertaTriaje validado."""
    contenido = hallazgo.strip()
    if not contenido:
        raise ValueError("El hallazgo o log no puede estar vacío.")

    texto_lower = contenido.lower()
    identificador = alerta_id or _generar_id_alerta(contenido)

    for regla in REGLAS_HALLAZGOS:
        if any(clave in texto_lower for clave in regla["claves"]):
            confianza = (
                confianza_override
                if confianza_override is not None
                else float(regla["confianza"])
            )
            return AlertaTriaje(
                alerta_id=identificador,
                tipo_ataque=regla["tipo_ataque"],
                severidad=regla["severidad"],
                confianza=confianza,
                tecnica_mitre=regla["tecnica_mitre"],
                resumen=contenido[:240],
                accion_recomendada=regla["accion_recomendada"],
            )

    confianza_ambigua = confianza_override if confianza_override is not None else 0.45

    if usar_ia:
        try:
            return _evaluar_con_ollama(
                contenido=contenido,
                identificador=identificador,
                confianza_base=confianza_ambigua,
                cliente_ia=cliente_ia or ClienteOllama(),
            )
        except Exception:
            pass

    return AlertaTriaje(
        alerta_id=identificador,
        tipo_ataque="Evento anómalo sin clasificar",
        severidad="baja",
        confianza=confianza_ambigua,
        tecnica_mitre=None,
        resumen=contenido[:240],
        accion_recomendada=(
            "Revisar manualmente el contexto del log y contrastar con "
            "tráfico base del servicio."
        ),
    )


def evaluar_lote(hallazgos: list[str]) -> list[AlertaTriaje]:
    """Evalúa una lista de logs o hallazgos y devuelve sus esquemas validados."""
    return [evaluar_hallazgo(item) for item in hallazgos]


def _evaluar_con_ollama(
    contenido: str,
    identificador: str,
    confianza_base: float,
    cliente_ia: ClienteOllama,
) -> AlertaTriaje:
    ejemplo_json = json.dumps(
        {
            "alerta_id": identificador,
            "tipo_ataque": "Posible tunelizacion DNS / Exfiltracion",
            "severidad": "alta",
            "confianza": 0.72,
            "requiere_revision_humana": True,
            "tecnica_mitre": "T1048.003",
            "resumen": contenido[:240],
            "accion_recomendada": "Inspeccionar consultas DNS TXT y volumen hacia el dominio externo.",
        },
        ensure_ascii=False,
    )
    prompt_sistema = (
        "Sos un analista Blue Team de triaje de logs. "
        "Devolvé ÚNICAMENTE un objeto JSON con estas claves exactas: "
        "alerta_id, tipo_ataque, severidad, confianza, requiere_revision_humana, "
        "tecnica_mitre, resumen, accion_recomendada.\n"
        f"Ejemplo de formato:\n{ejemplo_json}"
    )
    prompt_usuario = f"Clasificá este log:\n{contenido}"

    alerta = cliente_ia.clasificar_estructurado(
        prompt_sistema=prompt_sistema,
        prompt_usuario=prompt_usuario,
        esquema=AlertaTriaje,
    )

    alerta.alerta_id = identificador
    if not alerta.resumen:
        alerta.resumen = contenido[:240]

    severidad_norm = str(getattr(alerta, "severidad", "")).lower()
    confianza_val = float(getattr(alerta, "confianza", confianza_base))
    if confianza_val < 0.75 or severidad_norm in {"alta", "critica", "crítica", "high", "critical"}:
        if hasattr(alerta, "requiere_revision_humana"):
            alerta.requiere_revision_humana = True

    return alerta
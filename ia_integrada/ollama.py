from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Type, TypeVar

from pydantic import BaseModel, ValidationError

SchemaT = TypeVar("SchemaT", bound=BaseModel)


class ErrorOllama(Exception):
    """Error al consultar o validar la respuesta desde Ollama."""


class ClienteOllama:
    def __init__(
        self,
        modelo: str = "qwen2.5-coder:1.5b",
        host: str = "http://localhost:11434",
        timeout: int = 45,
    ) -> None:
        self.modelo = modelo
        self.host = host.rstrip("/")
        self.timeout = timeout

    def clasificar_estructurado(
        self,
        prompt_sistema: str,
        prompt_usuario: str,
        esquema: Type[SchemaT],
    ) -> SchemaT:
        payload: dict[str, Any] = {
            "model": self.modelo,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": prompt_sistema},
                {"role": "user", "content": prompt_usuario},
            ],
        }
        solicitud = urllib.request.Request(
            url=f"{self.host}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(solicitud, timeout=self.timeout) as respuesta:
                cuerpo = json.loads(respuesta.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise ErrorOllama(f"No se pudo conectar con Ollama en {self.host}: {exc}") from exc
        except (TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ErrorOllama(f"Respuesta inválida de Ollama: {exc}") from exc

        contenido = cuerpo.get("message", {}).get("content", "")
        if not isinstance(contenido, str) or not contenido.strip():
            raise ErrorOllama("Ollama devolvió un contenido vacío.")

        try:
            datos = json.loads(contenido)
        except json.JSONDecodeError as exc:
            raise ErrorOllama(f"El contenido de Ollama no es JSON válido: {exc}") from exc

        if isinstance(datos, dict):
            if (
                len(datos) == 1
                and esquema.__name__ in datos
                and isinstance(datos[esquema.__name__], dict)
            ):
                datos = datos[esquema.__name__]

            normalizado = {str(k).strip().lower(): v for k, v in datos.items()}
            mapeo = {
                "tipo": "tipo_ataque",
                "tipo_de_ataque": "tipo_ataque",
                "alert_type": "tipo_ataque",
                "severidad": "severidad",
                "severity": "severidad",
                "confianza": "confianza",
                "confidence": "confianza",
                "mitre": "tecnica_mitre",
                "tecnica": "tecnica_mitre",
                "resumen": "resumen",
                "summary": "resumen",
                "tipoalerta": "tipo_ataque",
"tipo_alerta": "tipo_ataque",
                "accion": "accion_recomendada",
                "recomendacion": "accion_recomendada",
                "accion_recomendada": "accion_recomendada",
                "recommendation": "accion_recomendada",
                "alerta_id": "alerta_id",
                "id": "alerta_id",
                "requiere_revision_humana": "requiere_revision_humana",
            }
            limpio: dict[str, Any] = {}
            for clave, valor in normalizado.items():
                destino = mapeo.get(clave, clave)
                limpio[destino] = valor

            limpio.setdefault("alerta_id", "ALT-IA-0000")
            limpio.setdefault("confianza", 0.5)
            limpio.setdefault("requiere_revision_humana", True)
            limpio.setdefault("resumen", "Evento de seguridad analizado mediante triaje asistido por IA.")
            limpio.setdefault("tipo_ataque", "Evento de seguridad sin clasificar")
            limpio.setdefault("accion_recomendada", "Revisar el evento" \
             " y contrastar con el contexto de red/sistema.")
            if "accion_recomendada" not in limpio and "recomendacion_accion" in limpio:
                limpio["accion_recomendada"] = limpio["recomendacion_accion"]
            datos = limpio

        try:
            return esquema.model_validate(datos)
        except ValidationError as exc:
            raise ErrorOllama(f"La respuesta no cumple con {esquema.__name__}: {exc}") from exc
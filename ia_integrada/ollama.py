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
        modelo: str = "qwen2.5-coder:7b",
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
            with urllib.request.urlopen(solicitud, timeout=self.timeout) as resp:
                cuerpo = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise ErrorOllama(f"No se pudo obtener respuesta de Ollama: {exc}") from exc

        contenido = cuerpo.get("message", {}).get("content", "")
        if not contenido:
            raise ErrorOllama("Ollama devolvió contenido vacío.")

        try:
            datos = json.loads(contenido)
            return esquema.model_validate(datos)
        except (json.JSONDecodeError, ValidationError) as exc:
            raise ErrorOllama(f"La respuesta no cumple con {esquema.__name__}: {exc}") from exc
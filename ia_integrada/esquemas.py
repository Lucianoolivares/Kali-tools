from typing import Literal
from pydantic import BaseModel, Field, model_validator


class AlertaTriaje(BaseModel):
    alerta_id: str = Field(..., min_length=1, description="Identificador de la alerta o evento")
    tipo_ataque: str = Field(..., min_length=1, description="Categoría detectada, ej. SQL Injection o XSS")
    severidad: Literal["baja", "media", "alta", "critica"] = Field(
        default="media",
        description="Nivel de severidad estimado",
    )
    confianza: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Nivel de confianza entre 0.0 y 1.0",
    )
    requiere_revision_humana: bool = Field(
        default=False,
        description="Se activa automáticamente si la confianza es menor a 0.7",
    )
    tecnica_mitre: str | None = Field(
        default=None,
        description="ID o nombre de técnica MITRE ATT&CK si aplica, ej. T1190",
    )
    resumen: str = Field(..., min_length=1, description="Explicación breve del hallazgo")
    accion_recomendada: str = Field(..., min_length=1, description="Siguiente paso sugerido para Blue Team")

    @model_validator(mode="after")
    def aplicar_umbral_revision(self) -> "AlertaTriaje":
        if self.confianza < 0.7:
            self.requiere_revision_humana = True
        return self
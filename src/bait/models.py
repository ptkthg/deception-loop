"""Estruturas de dados dos IoCs capturados pelas iscas."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

# IP usado quando nao ha uma origem de rede real associada ao evento.
# O watchdog observa o sistema de arquivos local e nao expoe o peer de rede,
# entao eventos locais recebem este valor de simulacao.
DEFAULT_SOURCE_IP = "192.168.1.100"

EVENT_CREATED = "created"
EVENT_MODIFIED = "modified"
VALID_EVENT_TYPES = (EVENT_CREATED, EVENT_MODIFIED)


def _now_iso() -> str:
    """Timestamp ISO-8601 local, com offset de fuso, precisao de segundos."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


@dataclass(slots=True)
class EventIoC:
    """Indicador de comprometimento gerado por um evento em arquivo-isca."""

    file_path: str
    file_name: str
    sha256: str
    file_size: int
    timestamp: str = field(default_factory=_now_iso)
    source_ip: str = DEFAULT_SOURCE_IP
    event_type: str = EVENT_MODIFIED
    #: Primeiros bytes do arquivo em hexadecimal ("4D 5A 90 00 ...").
    #: Usado para identificar o conteudo quando o modulo "hash" do YARA nao
    #: esta disponivel — o que acontece quando o yara-python e compilado sem
    #: OpenSSL, caso comum em Linux.
    header_hex: str = ""

    def __post_init__(self) -> None:
        if self.event_type not in VALID_EVENT_TYPES:
            raise ValueError(
                f"event_type invalido: {self.event_type!r}. "
                f"Esperado um de {VALID_EVENT_TYPES}."
            )
        if self.file_size < 0:
            raise ValueError(f"file_size nao pode ser negativo: {self.file_size}")

    def to_dict(self) -> dict[str, Any]:
        """Representacao serializavel (JSON, template Jinja2, log)."""
        return asdict(self)

    def __str__(self) -> str:
        return (
            f"[{self.timestamp}] {self.event_type.upper()} "
            f"{self.file_name} ({self.file_size} bytes) "
            f"sha256={self.sha256[:16]}... origem={self.source_ip}"
        )

"""Leitura dos metadados das regras ja gravadas em ``rules/``.

Compartilhado entre a CLI (``main.py list-rules``) e o dashboard web
(``app.py``), para que ambos leiam os artefatos da mesma forma.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

TIPO_YARA = "YARA"
TIPO_FW_WINDOWS = "Firewall/Win"
TIPO_FW_LINUX = "Firewall/Linux"

_RE_YARA_NOME = re.compile(r"^\s*rule\s+([A-Za-z_]\w*)", re.MULTILINE)
_RE_FW_REGRA = re.compile(r"^#\s*Regra\.*:\s*(\S+)", re.MULTILINE)
_RE_FW_SHA = re.compile(r"^#\s*IoC SHA256\.*:\s*([0-9a-fA-F]{64})", re.MULTILINE)
_RE_FW_DATA = re.compile(r"^#\s*Gerado em\.*:\s*(\S+)", re.MULTILINE)
_RE_FW_MOTIVO = re.compile(r"^#\s*Motivo\.*:\s*(.+)$", re.MULTILINE)
# Cobre netsh (remoteip=), iptables (-s) e nft (ip saddr).
_RE_FW_IP = re.compile(
    r"remoteip=([0-9a-fA-F.:]+)|-s\s+([0-9a-fA-F.:]+)|ip\s+saddr\s+([0-9a-fA-F.:]+)"
)


@dataclass
class RegistroDeRegra:
    """Metadados extraidos de um artefato gravado em ``rules/``."""

    nome: str
    tipo: str
    sha256: str
    ip: str
    criada_em: str
    arquivo: str
    caminho: Path
    file_name: str = ""

    @property
    def eh_yara(self) -> bool:
        return self.tipo == TIPO_YARA

    def conteudo(self) -> str:
        """Codigo-fonte completo do artefato."""
        return self.caminho.read_text(encoding="utf-8", errors="replace")


def _meta(conteudo: str, chave: str) -> str:
    """Le um campo do bloco ``meta:`` de uma regra YARA."""
    achado = re.search(
        rf'^\s*{re.escape(chave)}\s*=\s*"([^"]*)"', conteudo, re.MULTILINE
    )
    return achado.group(1) if achado else ""


def _mtime(caminho: Path) -> str:
    return datetime.fromtimestamp(caminho.stat().st_mtime).isoformat(timespec="seconds")


def ler_regra_yara(caminho: Path) -> RegistroDeRegra:
    conteudo = caminho.read_text(encoding="utf-8", errors="replace")
    nome = _RE_YARA_NOME.search(conteudo)
    return RegistroDeRegra(
        nome=nome.group(1) if nome else caminho.stem,
        tipo=TIPO_YARA,
        sha256=_meta(conteudo, "sha256"),
        ip=_meta(conteudo, "source_ip"),
        criada_em=_meta(conteudo, "date") or _mtime(caminho),
        arquivo=caminho.name,
        caminho=caminho,
        file_name=_meta(conteudo, "file_name"),
    )


def ler_regra_firewall(caminho: Path) -> RegistroDeRegra:
    conteudo = caminho.read_text(encoding="utf-8", errors="replace")
    nome = _RE_FW_REGRA.search(conteudo)
    sha = _RE_FW_SHA.search(conteudo)
    data = _RE_FW_DATA.search(conteudo)
    ip_match = _RE_FW_IP.search(conteudo)
    ip = next((g for g in ip_match.groups() if g), "") if ip_match else ""

    # O nome do arquivo-isca aparece no motivo: "IoC em arquivo-isca 'x.exe' (...)"
    motivo = _RE_FW_MOTIVO.search(conteudo)
    alvo_nome = ""
    if motivo:
        entre_aspas = re.search(r"'([^']+)'", motivo.group(1))
        alvo_nome = entre_aspas.group(1) if entre_aspas else ""

    return RegistroDeRegra(
        nome=nome.group(1) if nome else caminho.stem,
        tipo=TIPO_FW_WINDOWS if caminho.suffix == ".ps1" else TIPO_FW_LINUX,
        sha256=sha.group(1) if sha else "",
        ip=ip,
        criada_em=data.group(1) if data else _mtime(caminho),
        arquivo=caminho.name,
        caminho=caminho,
        file_name=alvo_nome,
    )


def coletar_regras(rules_dir: str | Path) -> list[RegistroDeRegra]:
    """Varre o diretorio de regras e devolve os registros, mais recentes primeiro."""
    diretorio = Path(rules_dir)
    if not diretorio.is_dir():
        return []

    registros: list[RegistroDeRegra] = []
    for caminho in sorted(diretorio.glob("*")):
        if not caminho.is_file():
            continue
        try:
            if caminho.suffix == ".yar":
                registros.append(ler_regra_yara(caminho))
            elif caminho.suffix in (".ps1", ".sh"):
                registros.append(ler_regra_firewall(caminho))
        except OSError as exc:
            logger.warning("Nao foi possivel ler %s: %s", caminho.name, exc)

    registros.sort(key=lambda r: (r.criada_em, r.nome), reverse=True)
    return registros

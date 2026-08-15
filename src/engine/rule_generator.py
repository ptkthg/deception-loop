"""Geracao automatica de regras YARA e de firewall a partir de IoCs."""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yara
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from jinja2 import TemplateNotFound, TemplateSyntaxError

from ..bait.models import EventIoC

logger = logging.getLogger(__name__)

YARA_TEMPLATE = "yara_template.j2"
FIREWALL_TEMPLATE = "firewall_template.j2"

#: Plataformas de firewall suportadas -> extensao do script gerado.
PLATFORM_EXTENSIONS = {
    "windows": ".ps1",
    "linux_iptables": ".sh",
    "linux_nft": ".sh",
}

#: Identificadores YARA validos: letra/underscore seguido de alfanumericos.
_INVALID_IDENTIFIER_CHARS = re.compile(r"[^A-Za-z0-9_]")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class RuleGenerationError(Exception):
    """Falha ao gerar uma regra."""


class TemplateRenderError(RuleGenerationError):
    """Template ausente, corrompido ou com variavel obrigatoria faltando."""


class YaraValidationError(RuleGenerationError):
    """A regra YARA gerada nao compilou."""


class EmptyFileError(RuleGenerationError):
    """IoC de arquivo vazio: nao rende regra por hash utilizavel."""


@lru_cache(maxsize=1)
def hash_disponivel() -> bool:
    """True se este build do YARA sabe calcular hashes na condicao.

    O modulo "hash" do YARA depende do OpenSSL. A wheel oficial do Windows ja
    o embute, mas em Linux o yara-python costuma ser compilado do codigo-fonte
    e, sem libssl-dev presente, o modulo sai sem os campos md5/sha1/sha256.
    Nesse caso ``hash.sha256`` falha na compilacao com
    ``invalid field name "sha256"``.

    Testamos uma vez, compilando uma regra sonda, em vez de assumir.
    """
    sonda = (
        'import "hash"\n'
        "rule dl_probe_hash { condition: "
        'hash.sha256(0, filesize) == "00" }'
    )
    try:
        yara.compile(source=sonda)
    except Exception:
        logger.warning(
            "Modulo 'hash' do YARA sem suporte a SHA256 (yara-python compilado "
            "sem OpenSSL). As regras vao identificar o arquivo pelo cabecalho "
            "em hexadecimal. Para restaurar a identificacao por hash, instale "
            "libssl-dev antes do yara-python."
        )
        return False
    return True


def escape_yara_string(value: str) -> str:
    r"""Escapa um valor para uso dentro de uma string YARA entre aspas.

    Crucial no Windows: caminhos como ``D:\Projetos\nova`` contem barras
    invertidas, que o YARA interpreta como escapes. Sem isso, ``\n`` viraria
    quebra de linha e a regra falharia ao compilar ou mudaria de significado.
    """
    out = []
    for char in value:
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char == "\t":
            out.append("\\t")
        elif char in ("\n", "\r"):
            out.append("\\n" if char == "\n" else "\\r")
        else:
            out.append(char)
    return "".join(out)


def sanitize_identifier(value: str, prefix: str = "DL") -> str:
    """Converte um texto arbitrario num identificador YARA valido."""
    cleaned = _INVALID_IDENTIFIER_CHARS.sub("_", value).strip("_")
    if not cleaned:
        cleaned = "unknown"
    if not cleaned[0].isalpha() and cleaned[0] != "_":
        cleaned = f"{prefix}_{cleaned}"
    return cleaned


class RuleGenerator:
    """Renderiza, valida e persiste regras derivadas de :class:`EventIoC`.

    Exemplo::

        gen = RuleGenerator("src/templates", "rules")
        caminhos = gen.process_ioc(ioc, platform_target="windows")
        print(caminhos["yara_rule_path"], caminhos["firewall_rule_path"])
    """

    def __init__(
        self,
        templates_dir: str | Path,
        rules_dir: str | Path,
        author: str = "Deception Loop",
        severity: str = "high",
    ) -> None:
        self.templates_dir = Path(templates_dir).resolve()
        self.rules_dir = Path(rules_dir).resolve()
        self.author = author
        self.severity = severity

        if not self.templates_dir.is_dir():
            raise TemplateRenderError(
                f"Diretorio de templates inexistente: {self.templates_dir}"
            )

        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self.env = Environment(
            loader=FileSystemLoader(str(self.templates_dir)),
            undefined=StrictUndefined,  # variavel faltando vira erro, nao string vazia
            keep_trailing_newline=True,
        )

    # ------------------------------------------------------------------
    # Infraestrutura
    # ------------------------------------------------------------------
    def _render(self, template_name: str, context: dict[str, Any]) -> str:
        """Renderiza um template, convertendo qualquer falha em TemplateRenderError."""
        try:
            template = self.env.get_template(template_name)
        except TemplateNotFound as exc:
            raise TemplateRenderError(
                f"Template '{template_name}' nao encontrado em {self.templates_dir}"
            ) from exc
        except TemplateSyntaxError as exc:
            raise TemplateRenderError(
                f"Template '{template_name}' corrompido "
                f"(erro de sintaxe Jinja2 na linha {exc.lineno}): {exc.message}"
            ) from exc

        try:
            return template.render(**context)
        except TemplateSyntaxError as exc:
            raise TemplateRenderError(
                f"Template '{template_name}' corrompido "
                f"(erro de sintaxe Jinja2 na linha {exc.lineno}): {exc.message}"
            ) from exc
        except Exception as exc:
            raise TemplateRenderError(
                f"Falha ao renderizar '{template_name}': {exc}"
            ) from exc

    @staticmethod
    def _write(path: Path, content: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        return path

    # ------------------------------------------------------------------
    # YARA
    # ------------------------------------------------------------------
    def render_yara_source(self, ioc: EventIoC) -> str:
        """Renderiza o codigo YARA sem validar nem gravar em disco."""
        if not _SHA256_RE.match(ioc.sha256):
            raise RuleGenerationError(
                f"SHA256 invalido no IoC: {ioc.sha256!r} (esperado 64 digitos hex)"
            )
        if ioc.file_size == 0:
            # Um arquivo vazio geraria 'filesize == 0', que casa com TODO arquivo
            # vazio do parque. Acontece de verdade: o Windows cria o arquivo antes
            # de gravar o conteudo, e o watchdog ve esse estado transitorio.
            raise EmptyFileError(
                f"Arquivo vazio ({ioc.file_name}): regra por hash geraria falso "
                "positivo em qualquer arquivo de 0 byte. IoC descartado."
            )

        rule_name = sanitize_identifier(f"DL_Bait_{ioc.sha256[:10]}")
        imports, strings, condition = self._identificacao(ioc)
        context = {
            "imports": imports,
            "rule_name": rule_name,
            "description": (
                f"Arquivo-isca '{escape_yara_string(ioc.file_name)}' "
                f"{ioc.event_type} no honeypot - possivel exfiltracao"
            ),
            "author": self.author,
            "date": ioc.timestamp,
            "severity": self.severity,
            "source": "deception-loop-bait",
            "file_name": escape_yara_string(ioc.file_name),
            "sha256": ioc.sha256.lower(),
            "file_size": ioc.file_size,
            "source_ip": escape_yara_string(ioc.source_ip),
            "reference": escape_yara_string(ioc.file_path),
            "strings": strings,
            "condition": condition,
        }
        return self._render(YARA_TEMPLATE, context)

    def _identificacao(self, ioc: EventIoC) -> tuple[list[str], list[dict], str]:
        """Como a regra identifica o arquivo: (imports, strings, condition).

        Sempre por **conteudo**, nunca pelo nome — assim a regra detecta copias
        renomeadas da isca em qualquer host. O criterio depende do que este
        build do YARA suporta.
        """
        if hash_disponivel():
            # Melhor caso: identificacao criptografica exata.
            return (
                ["hash"],
                [],
                f"filesize == {ioc.file_size} and "
                f'hash.sha256(0, filesize) == "{ioc.sha256.lower()}"',
            )

        # Sem o modulo hash: casa o tamanho exato com os primeiros bytes do
        # arquivo. Nao e criptografico, mas continua sendo conteudo — e a
        # combinacao com o tamanho exato torna a colisao improvavel na pratica.
        if ioc.header_hex:
            return (
                [],
                # "modifiers" precisa existir: o template usa StrictUndefined,
                # entao chave ausente vira erro em vez de virar string vazia.
                [{"id": "inicio", "type": "hex", "value": ioc.header_hex,
                  "modifiers": []}],
                f"filesize == {ioc.file_size} and $inicio at 0",
            )

        # Ultimo recurso: nem hash nem cabecalho. Uma regra so de tamanho
        # casaria com arquivos alheios, entao preferimos falhar alto.
        raise RuleGenerationError(
            f"Sem criterio de conteudo para {ioc.file_name}: este build do YARA "
            "nao expoe hash.sha256 e o IoC nao trouxe o cabecalho do arquivo. "
            "Instale libssl-dev antes do yara-python para restaurar a "
            "identificacao por hash."
        )

    @staticmethod
    def validate_yara(yara_code: str) -> None:
        """Compila a regra para provar que a sintaxe e valida.

        :raises YaraValidationError: se o YARA rejeitar o codigo.
        """
        try:
            yara.compile(source=yara_code)
        except (yara.SyntaxError, yara.Error) as exc:
            numbered = "\n".join(
                f"{i:>3} | {line}" for i, line in enumerate(yara_code.splitlines(), 1)
            )
            raise YaraValidationError(
                f"A regra YARA gerada nao compilou: {exc}\n"
                f"--- codigo rejeitado ---\n{numbered}"
            ) from exc

    def generate_yara_rule(self, ioc: EventIoC) -> str:
        """Gera, valida e salva a regra YARA. Devolve o caminho do arquivo."""
        yara_code = self.render_yara_source(ioc)
        self.validate_yara(yara_code)

        destino = self.rules_dir / f"yara_{ioc.sha256[:10].lower()}.yar"
        self._write(destino, yara_code)
        logger.info("Regra YARA gerada: %s", destino)
        return str(destino)

    # ------------------------------------------------------------------
    # Firewall
    # ------------------------------------------------------------------
    def render_firewall_source(
        self, ioc: EventIoC, platform_target: str = "windows"
    ) -> str:
        """Renderiza o script de bloqueio sem gravar em disco."""
        if platform_target not in PLATFORM_EXTENSIONS:
            raise RuleGenerationError(
                f"Plataforma nao suportada: {platform_target!r}. "
                f"Use uma de {sorted(PLATFORM_EXTENSIONS)}."
            )
        if not ioc.source_ip:
            raise RuleGenerationError("IoC sem source_ip: nada a bloquear.")

        context = {
            "platform": platform_target,
            "rule_name": sanitize_identifier(f"DL_Block_{ioc.source_ip}"),
            "reason": (
                f"IoC em arquivo-isca '{ioc.file_name}' ({ioc.event_type}) "
                f"detectado pelo Deception Loop"
            ),
            "date": ioc.timestamp,
            "sha256": ioc.sha256,
            "ips": [ioc.source_ip],
        }
        return self._render(FIREWALL_TEMPLATE, context)

    def generate_firewall_rule(
        self, ioc: EventIoC, platform_target: str = "windows"
    ) -> str:
        """Gera e salva o script de bloqueio de IP. Devolve o caminho do arquivo."""
        script = self.render_firewall_source(ioc, platform_target)

        extensao = PLATFORM_EXTENSIONS[platform_target]
        # Nao-alfanumericos viram "_": cobre os pontos do IPv4 e tambem os
        # dois-pontos do IPv6, que sao invalidos em nomes de arquivo no Windows.
        ip_slug = _INVALID_IDENTIFIER_CHARS.sub("_", ioc.source_ip)
        destino = self.rules_dir / f"firewall_block_{ip_slug}{extensao}"

        self._write(destino, script)
        logger.info("Script de firewall gerado: %s", destino)
        return str(destino)

    # ------------------------------------------------------------------
    # Pipeline unificado
    # ------------------------------------------------------------------
    def process_ioc(
        self, ioc: EventIoC, platform_target: str = "windows"
    ) -> dict[str, str]:
        """Gera ambas as regras para um IoC.

        :return: ``{"yara_rule_path": ..., "firewall_rule_path": ...}``
        """
        resultado = {
            "yara_rule_path": self.generate_yara_rule(ioc),
            "firewall_rule_path": self.generate_firewall_rule(ioc, platform_target),
        }
        logger.info("IoC processado: %s -> %s", ioc.file_name, resultado)
        return resultado

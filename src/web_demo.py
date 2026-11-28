"""Stateless public demo: the existing engine, without a persistent observer."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from uuid import uuid4

import yara

from .bait.models import EventIoC
from .engine.rule_generator import PLATFORM_EXTENSIONS, RuleGenerator, hash_disponivel

TEMPLATES = Path(__file__).resolve().parent / "templates"


def _text(payload: dict, key: str, default: str = "", limit: int = 160) -> str:
    value = payload.get(key, default)
    if not isinstance(value, str) or len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"Campo {key}: use texto sem quebras de linha, com até {limit} caracteres.")
    return value.strip()


def generate(payload: object) -> dict:
    """Validate bounded inputs, compile real rules, return artifacts in memory."""
    if not isinstance(payload, dict):
        raise ValueError("Envie um objeto JSON.")
    action = payload.get("action")
    allowed = {
        "simulate": {"action", "platform", "source_ip"},
        "hash": {"action", "hash", "size", "name"},
    }
    if not isinstance(action, str) or action not in allowed:
        raise ValueError("Ação inválida: use simulate ou hash.")
    if set(payload) - allowed[action]:
        raise ValueError("A requisição contém campos desconhecidos.")
    started = perf_counter()
    if not hash_disponivel():
        raise RuntimeError("O módulo hash do YARA está indisponível.")

    with TemporaryDirectory(prefix="deception-loop-") as folder:
        engine = RuleGenerator(TEMPLATES, folder)
        if action == "hash":
            digest = _text(payload, "hash", limit=64).lower()
            if not re.fullmatch(r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})", digest):
                raise ValueError("Informe um hash MD5, SHA-1 ou SHA-256 hexadecimal válido.")
            size = payload.get("size")
            if size is not None and (type(size) is not int or not 1 <= size <= 10**12):
                raise ValueError("O tamanho deve ser um inteiro positivo de até 1 TB, ou ficar vazio.")
            name = _text(payload, "name", default="amostra de origem externa")
            source = engine.render_yara_de_hash(digest, size, name)
            engine.validate_yara(source)
            return {
                "mode": "external_hash", "validated": True,
                "positive_match": None, "negative_match": None,
                "elapsed_ms": round((perf_counter() - started) * 1000, 2),
                "ioc": {"sha256": digest if len(digest) == 64 else None, "hash": digest,
                        "file_name": name, "file_size": size},
                "artifacts": [{"name": f"yara_ioc_{digest[:10]}.yar", "kind": "YARA", "content": source}],
                "steps": ["Hash externo recebido", "Template YARA renderizado", "Compilação YARA aprovada"],
            }

        platform = _text(payload, "platform", "windows", 32)
        if platform not in PLATFORM_EXTENSIONS:
            raise ValueError("Escolha Windows, Linux iptables ou Linux nftables.")
        ip = _text(payload, "source_ip", "192.0.2.10", 15)
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except ipaddress.AddressValueError:
            raise ValueError("Informe um IPv4 válido para a origem simulada.") from None

        sample = ("Deception Loop: arquivo fictício para demonstração. " + uuid4().hex).encode("utf-8")
        digest = hashlib.sha256(sample).hexdigest()
        ioc = EventIoC(file_path="demo/isca_ficticia.txt", file_name="isca_ficticia.txt",
                       sha256=digest, file_size=len(sample), source_ip=ip, event_type="modified")
        source = engine.render_yara_source(ioc)
        engine.validate_yara(source)
        compiled = yara.compile(source=source)
        positive = bool(compiled.match(data=sample, timeout=2))
        negative = bool(compiled.match(data=b"Controle benigno, distinto da isca.", timeout=2))
        if not positive or negative:
            raise RuntimeError("A regra falhou no controle de qualidade.")
        firewall = engine.render_firewall_source(ioc, platform)
        return {
            "mode": "simulation", "validated": True,
            "positive_match": positive, "negative_match": negative,
            "elapsed_ms": round((perf_counter() - started) * 1000, 2),
            "ioc": ioc.to_dict(),
            "artifacts": [
                {"name": f"yara_{digest[:10]}.yar", "kind": "YARA", "content": source},
                {"name": f"firewall_block_{ip.replace('.', '_')}{PLATFORM_EXTENSIONS[platform]}",
                 "kind": "Firewall", "content": firewall},
            ],
            "steps": ["Evento simulado criado", "SHA-256 calculado dos bytes fictícios",
                      "Regra YARA compilada", "Caso positivo detectado e negativo descartado",
                      "Script de firewall gerado; nenhum comando executado"],
        }

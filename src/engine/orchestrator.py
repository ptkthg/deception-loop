"""Feedback loop completo: isca -> IoC -> regras geradas em disco.

Une :class:`HoneypotMonitor` e :class:`RuleGenerator` num unico objeto de
controle. Cada evento em arquivo-isca vira automaticamente uma regra YARA
validada e um script de bloqueio de firewall.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..bait.models import EventIoC
from ..bait.monitor import HoneypotMonitor
from .rule_generator import (
    EmptyFileError,
    RuleGenerationError,
    RuleGenerator,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class GeneratedRules:
    """Resultado de um ciclo completo do loop."""

    ioc: EventIoC
    yara_rule_path: str
    firewall_rule_path: str

    def to_dict(self) -> dict[str, str]:
        return {
            "yara_rule_path": self.yara_rule_path,
            "firewall_rule_path": self.firewall_rule_path,
        }


#: Notificado a cada par de regras gravado em disco.
RuleCallback = Callable[[GeneratedRules], None]
#: Notificado quando um IoC nao rende regras (arquivo vazio, template quebrado).
ErrorCallback = Callable[[EventIoC, Exception], None]


@dataclass
class LoopStats:
    """Contadores do ciclo, uteis para diagnostico e para os testes."""

    iocs_recebidos: int = 0
    regras_geradas: int = 0
    descartados_vazios: int = 0
    falhas: int = 0


class DeceptionLoopOrchestrator:
    """Orquestra o ciclo isca -> IoC -> regra.

    Exemplo::

        loop = DeceptionLoopOrchestrator("honeypot", "src/templates", "rules")
        loop.register_rule_callback(lambda r: print(r.yara_rule_path))
        loop.start()
        ...
        loop.stop()
    """

    def __init__(
        self,
        honeypot_dir: str | Path,
        templates_dir: str | Path,
        rules_dir: str | Path,
        platform_target: str = "windows",
        source_ip: str | None = None,
    ) -> None:
        self.platform_target = platform_target
        self.rules_dir = Path(rules_dir).resolve()

        monitor_kwargs = {"source_ip": source_ip} if source_ip else {}
        self.monitor = HoneypotMonitor(honeypot_dir, **monitor_kwargs)
        self.generator = RuleGenerator(templates_dir, rules_dir)

        self.stats = LoopStats()
        self._history: list[GeneratedRules] = []
        self._rule_callbacks: list[RuleCallback] = []
        self._error_callbacks: list[ErrorCallback] = []
        self._lock = threading.Lock()

        # O elo do loop: todo IoC do monitor passa pelo gerador.
        self.monitor.register_callback(self._handle_ioc)

    # ------------------------------------------------------------------
    # Notificacoes
    # ------------------------------------------------------------------
    def register_rule_callback(self, callback: RuleCallback) -> RuleCallback:
        """Registra um callback disparado a cada par de regras gravado."""
        if not callable(callback):
            raise TypeError("O callback precisa ser chamavel.")
        with self._lock:
            if callback not in self._rule_callbacks:
                self._rule_callbacks.append(callback)
        return callback

    def register_error_callback(self, callback: ErrorCallback) -> ErrorCallback:
        """Registra um callback para IoCs que nao renderam regras."""
        if not callable(callback):
            raise TypeError("O callback precisa ser chamavel.")
        with self._lock:
            if callback not in self._error_callbacks:
                self._error_callbacks.append(callback)
        return callback

    def _notify(self, callbacks: list, *args: object) -> None:
        for callback in callbacks:
            try:
                callback(*args)
            except Exception:  # um callback ruim nao derruba a thread do observer
                logger.exception("Callback %r falhou.", callback)

    # ------------------------------------------------------------------
    # Nucleo do loop
    # ------------------------------------------------------------------
    def _handle_ioc(self, ioc: EventIoC) -> GeneratedRules | None:
        """Converte um IoC em regras. Roda na thread do observer."""
        with self._lock:
            self.stats.iocs_recebidos += 1

        try:
            caminhos = self.generator.process_ioc(
                ioc, platform_target=self.platform_target
            )
        except EmptyFileError as exc:
            # Estado transitorio de 0 byte durante a criacao do arquivo.
            # Nao e falha: o conteudo final gera outro evento.
            with self._lock:
                self.stats.descartados_vazios += 1
                erro_cbs = list(self._error_callbacks)
            logger.debug("IoC descartado (vazio): %s", ioc.file_name)
            self._notify(erro_cbs, ioc, exc)
            return None
        except RuleGenerationError as exc:
            with self._lock:
                self.stats.falhas += 1
                erro_cbs = list(self._error_callbacks)
            logger.error("Falha ao gerar regras para %s: %s", ioc.file_name, exc)
            self._notify(erro_cbs, ioc, exc)
            return None

        resultado = GeneratedRules(
            ioc=ioc,
            yara_rule_path=caminhos["yara_rule_path"],
            firewall_rule_path=caminhos["firewall_rule_path"],
        )

        with self._lock:
            self.stats.regras_geradas += 1
            self._history.append(resultado)
            regra_cbs = list(self._rule_callbacks)

        logger.info(
            "Regras geradas para %s -> YARA: %s | Firewall: %s",
            ioc.file_name,
            Path(resultado.yara_rule_path).name,
            Path(resultado.firewall_rule_path).name,
        )
        self._notify(regra_cbs, resultado)
        return resultado

    # ------------------------------------------------------------------
    # Historico
    # ------------------------------------------------------------------
    @property
    def history(self) -> list[GeneratedRules]:
        """Copia do historico de regras geradas nesta sessao."""
        with self._lock:
            return list(self._history)

    def wait_for_rules(self, count: int = 1, timeout: float = 3.0) -> bool:
        """Bloqueia ate acumular ``count`` pares de regras, ou estourar o timeout.

        O processamento acontece na thread do watchdog, entao quem chama
        ``start()`` precisa de um ponto de sincronizacao.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if len(self._history) >= count:
                    return True
            time.sleep(0.05)
        with self._lock:
            return len(self._history) >= count

    # ------------------------------------------------------------------
    # Controle
    # ------------------------------------------------------------------
    def is_running(self) -> bool:
        """True enquanto o observer estiver ativo."""
        return self.monitor.is_running

    def start(self) -> None:
        """Inicia o loop (nao bloqueante)."""
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self.monitor.start()
        logger.info(
            "Deception Loop ativo | isca=%s | regras=%s | alvo=%s",
            self.monitor.honeypot_dir,
            self.rules_dir,
            self.platform_target,
        )

    def stop(self, timeout: float = 5.0) -> None:
        """Para o loop e aguarda o encerramento da thread do observer."""
        self.monitor.stop(timeout)
        logger.info(
            "Deception Loop encerrado | IoCs=%d regras=%d vazios=%d falhas=%d",
            self.stats.iocs_recebidos,
            self.stats.regras_geradas,
            self.stats.descartados_vazios,
            self.stats.falhas,
        )

    def __enter__(self) -> "DeceptionLoopOrchestrator":
        self.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.stop()

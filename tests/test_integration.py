"""Testes de integracao do feedback loop completo (isca -> IoC -> regras)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
import yara

from src.engine.orchestrator import DeceptionLoopOrchestrator, GeneratedRules
from src.engine.rule_generator import EmptyFileError

from .simulate_attack import PAYLOAD_CONTENT, PAYLOAD_NAME, run_simulation

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REAL_TEMPLATES = PROJECT_ROOT / "src" / "templates"


@pytest.fixture
def ambiente(tmp_path: Path) -> tuple[Path, Path]:
    """Isca e diretorio de regras isolados, com uma isca no baseline."""
    honeypot = tmp_path / "honeypot"
    honeypot.mkdir()
    (honeypot / "senhas_confidenciais.txt").write_text(
        "usuario = adm\nsenha = isca\n", encoding="utf-8"
    )
    rules = tmp_path / "rules"
    rules.mkdir()
    return honeypot, rules


@pytest.fixture
def loop(ambiente: tuple[Path, Path]) -> DeceptionLoopOrchestrator:
    honeypot, rules = ambiente
    return DeceptionLoopOrchestrator(honeypot, REAL_TEMPLATES, rules)


# ----------------------------------------------------------------------
# 1. Simulacao de ataque completa (mesma verificacao do script standalone)
# ----------------------------------------------------------------------
class TestSimulacaoDeAtaque:
    def test_simulacao_end_to_end_passa(self, ambiente: tuple[Path, Path]) -> None:
        """Roda o mesmo run_simulation() do script, em diretorios temporarios."""
        honeypot, rules = ambiente
        resultado = run_simulation(
            honeypot_dir=honeypot,
            templates_dir=REAL_TEMPLATES,
            rules_dir=rules,
            cleanup=False,
        )

        falhas = [f"{c.nome}: {c.detalhe}" for c in resultado.failures()]
        assert resultado.passed, "verificacoes falharam -> " + "; ".join(falhas)
        assert len(resultado.checks) >= 7

    def test_simulacao_limpa_os_artefatos(self, ambiente: tuple[Path, Path]) -> None:
        honeypot, rules = ambiente
        resultado = run_simulation(
            honeypot_dir=honeypot, templates_dir=REAL_TEMPLATES,
            rules_dir=rules, cleanup=True,
        )
        assert resultado.passed
        assert not (honeypot / PAYLOAD_NAME).exists()
        assert Path(resultado.yara_rule_path).exists() is False
        assert Path(resultado.firewall_rule_path).exists() is False

    def test_simulacao_nao_deixa_o_observer_ligado(
        self, ambiente: tuple[Path, Path]
    ) -> None:
        """A thread do watchdog precisa morrer mesmo em caminho de sucesso."""
        honeypot, rules = ambiente
        antes = threading_ativas()
        run_simulation(honeypot, REAL_TEMPLATES, rules, cleanup=True)
        time.sleep(0.5)
        assert threading_ativas() <= antes + 1  # margem para threads do runner


def threading_ativas() -> int:
    import threading

    return threading.active_count()


# ----------------------------------------------------------------------
# 2. Loop completo com o orquestrador
# ----------------------------------------------------------------------
class TestFeedbackLoop:
    def test_payload_gera_regra_que_casa_com_ele(
        self, loop: DeceptionLoopOrchestrator, ambiente: tuple[Path, Path]
    ) -> None:
        honeypot, rules = ambiente
        with loop:
            time.sleep(0.3)
            payload = honeypot / PAYLOAD_NAME
            payload.write_bytes(PAYLOAD_CONTENT)
            assert loop.wait_for_rules(1, timeout=5.0), f"stats={loop.stats}"

        regras = loop.history[-1]
        compilada = yara.compile(filepath=regras.yara_rule_path)
        matches = compilada.match(str(payload))
        assert len(matches) == 1
        assert matches[0].rule.startswith("DL_Bait_")

    def test_callback_de_regra_e_notificado(
        self, loop: DeceptionLoopOrchestrator, ambiente: tuple[Path, Path]
    ) -> None:
        honeypot, _ = ambiente
        recebidos: list[GeneratedRules] = []
        loop.register_rule_callback(recebidos.append)

        with loop:
            time.sleep(0.3)
            (honeypot / PAYLOAD_NAME).write_bytes(PAYLOAD_CONTENT)
            assert loop.wait_for_rules(1, timeout=5.0)

        assert len(recebidos) == 1
        assert Path(recebidos[0].yara_rule_path).is_file()
        assert Path(recebidos[0].firewall_rule_path).is_file()

    def test_ambos_os_arquivos_chegam_ao_disco(
        self, loop: DeceptionLoopOrchestrator, ambiente: tuple[Path, Path]
    ) -> None:
        honeypot, rules = ambiente
        with loop:
            time.sleep(0.3)
            (honeypot / PAYLOAD_NAME).write_bytes(PAYLOAD_CONTENT)
            assert loop.wait_for_rules(1, timeout=5.0)

        assert len(list(rules.glob("*.yar"))) == 1
        assert len(list(rules.glob("firewall_block_*.ps1"))) == 1

    def test_stats_refletem_o_processamento(
        self, loop: DeceptionLoopOrchestrator, ambiente: tuple[Path, Path]
    ) -> None:
        honeypot, _ = ambiente
        with loop:
            time.sleep(0.3)
            (honeypot / PAYLOAD_NAME).write_bytes(PAYLOAD_CONTENT)
            assert loop.wait_for_rules(1, timeout=5.0)

        assert loop.stats.regras_geradas == 1
        assert loop.stats.iocs_recebidos >= 1
        assert loop.stats.falhas == 0

    def test_plataforma_linux_gera_script_sh(
        self, ambiente: tuple[Path, Path]
    ) -> None:
        honeypot, rules = ambiente
        loop = DeceptionLoopOrchestrator(
            honeypot, REAL_TEMPLATES, rules, platform_target="linux_iptables"
        )
        with loop:
            time.sleep(0.3)
            (honeypot / PAYLOAD_NAME).write_bytes(PAYLOAD_CONTENT)
            assert loop.wait_for_rules(1, timeout=5.0)

        script = Path(loop.history[-1].firewall_rule_path)
        assert script.suffix == ".sh"
        assert script.read_text(encoding="utf-8").startswith("#!/usr/bin/env bash")


# ----------------------------------------------------------------------
# 3. Controle de ciclo de vida
# ----------------------------------------------------------------------
class TestCicloDeVida:
    def test_start_stop_e_is_running(self, loop: DeceptionLoopOrchestrator) -> None:
        assert loop.is_running() is False
        loop.start()
        assert loop.is_running() is True
        loop.stop()
        assert loop.is_running() is False

    def test_context_manager(self, loop: DeceptionLoopOrchestrator) -> None:
        with loop as ativo:
            assert ativo.is_running() is True
        assert loop.is_running() is False

    def test_stop_sem_start_nao_quebra(self, loop: DeceptionLoopOrchestrator) -> None:
        loop.stop()  # nao deve levantar excecao
        assert loop.is_running() is False

    def test_nada_e_processado_depois_do_stop(
        self, loop: DeceptionLoopOrchestrator, ambiente: tuple[Path, Path]
    ) -> None:
        honeypot, rules = ambiente
        loop.start()
        time.sleep(0.3)
        loop.stop()

        (honeypot / "tardio.txt").write_bytes(b"escrito depois do stop")
        time.sleep(1.0)

        assert loop.stats.regras_geradas == 0
        assert list(rules.glob("*.yar")) == []


# ----------------------------------------------------------------------
# 4. Robustez do loop
# ----------------------------------------------------------------------
class TestRobustez:
    def test_arquivo_vazio_nao_gera_regra_nem_quebra_o_loop(
        self, loop: DeceptionLoopOrchestrator, ambiente: tuple[Path, Path]
    ) -> None:
        """0 byte e descartado, e o loop continua funcional depois disso."""
        honeypot, _ = ambiente
        erros: list[tuple] = []
        loop.register_error_callback(lambda ioc, exc: erros.append((ioc, exc)))

        # Chamada direta para evitar corrida com o watchdog no arquivo vazio.
        vazio = honeypot / "vazio.dat"
        vazio.write_bytes(b"")
        loop.monitor.process_path(vazio, "created")

        assert loop.stats.descartados_vazios == 1
        assert loop.stats.regras_geradas == 0
        assert isinstance(erros[0][1], EmptyFileError)

        # O loop segue vivo: um arquivo com conteudo ainda gera regra.
        real = honeypot / "com_conteudo.dat"
        real.write_bytes(b"agora tem conteudo de verdade")
        loop.monitor.process_path(real, "created")
        assert loop.stats.regras_geradas == 1

    def test_callback_que_falha_nao_derruba_o_loop(
        self, loop: DeceptionLoopOrchestrator, ambiente: tuple[Path, Path]
    ) -> None:
        honeypot, _ = ambiente
        bons: list[GeneratedRules] = []
        loop.register_rule_callback(lambda r: (_ for _ in ()).throw(RuntimeError("boom")))
        loop.register_rule_callback(bons.append)

        with loop:
            time.sleep(0.3)
            (honeypot / PAYLOAD_NAME).write_bytes(PAYLOAD_CONTENT)
            assert loop.wait_for_rules(1, timeout=5.0)

        assert len(bons) == 1
        assert loop.stats.regras_geradas == 1

    def test_dois_payloads_geram_duas_regras(
        self, loop: DeceptionLoopOrchestrator, ambiente: tuple[Path, Path]
    ) -> None:
        honeypot, rules = ambiente
        with loop:
            time.sleep(0.3)
            (honeypot / "payload_a.exe").write_bytes(b"primeiro payload simulado")
            (honeypot / "payload_b.exe").write_bytes(b"segundo payload simulado")
            assert loop.wait_for_rules(2, timeout=6.0), f"stats={loop.stats}"

        assert len(list(rules.glob("*.yar"))) == 2

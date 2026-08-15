"""Simulacao de ataque end-to-end contra o Deception Loop.

Escreve um payload falso na isca e verifica que o loop completo reagiu:
IoC capturado -> regra YARA validada -> match exato no payload -> script
de firewall gravado.

Uso::

    python tests/simulate_attack.py
    python tests/simulate_attack.py --keep      # nao limpa os artefatos
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

# Permite rodar como script solto: python tests/simulate_attack.py
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import yara  # noqa: E402
from rich.console import Console  # noqa: E402
from rich.table import Table  # noqa: E402

from src.engine.orchestrator import DeceptionLoopOrchestrator  # noqa: E402

PAYLOAD_NAME = "payload_malicioso_fake.exe"

# Conteudo inofensivo. Comeca com "MZ" so para parecer um PE aos olhos de um
# analista; nao e executavel e nao contem nenhuma assinatura de teste de
# antivirus (nada de EICAR), para nao acionar o AV da maquina.
PAYLOAD_CONTENT = (
    b"MZ\x90\x00\x03\x00\x00\x00"
    b"SIMULACAO DECEPTION LOOP - PAYLOAD FALSO, NAO EXECUTAVEL\n"
    b"Este arquivo existe apenas para validar o feedback loop de deteccao.\n"
)

ESTABILIZACAO_S = 1.0
TIMEOUT_PROCESSAMENTO_S = 3.0


@dataclass
class Check:
    nome: str
    ok: bool
    detalhe: str = ""


@dataclass
class SimulationResult:
    checks: list[Check] = field(default_factory=list)
    yara_rule_path: str | None = None
    firewall_rule_path: str | None = None

    def add(self, nome: str, ok: bool, detalhe: str = "") -> bool:
        self.checks.append(Check(nome, ok, detalhe))
        return ok

    @property
    def passed(self) -> bool:
        return bool(self.checks) and all(c.ok for c in self.checks)

    def failures(self) -> list[Check]:
        return [c for c in self.checks if not c.ok]


def run_simulation(
    honeypot_dir: Path,
    templates_dir: Path,
    rules_dir: Path,
    cleanup: bool = True,
) -> SimulationResult:
    """Executa a simulacao completa e devolve o resultado das verificacoes.

    Reutilizado pelo teste de integracao do pytest, que passa diretorios
    temporarios em vez dos diretorios reais do projeto.
    """
    resultado = SimulationResult()
    payload = honeypot_dir / PAYLOAD_NAME
    honeypot_dir.mkdir(parents=True, exist_ok=True)

    # Remove payload residual de uma execucao anterior com --keep ANTES de
    # instanciar o orquestrador. Se ele sobrevivesse ate o baseline, o hash
    # ficaria registrado e a reescrita do mesmo conteudo seria (corretamente)
    # deduplicada, deixando a simulacao sem nenhum IoC.
    payload.unlink(missing_ok=True)

    loop = DeceptionLoopOrchestrator(
        honeypot_dir=honeypot_dir,
        templates_dir=templates_dir,
        rules_dir=rules_dir,
        platform_target="windows",
    )

    try:
        # 1. Sobe o loop e deixa o observer assentar.
        loop.start()
        resultado.add("Orquestrador iniciado", loop.is_running())
        time.sleep(ESTABILIZACAO_S)

        # 2. O "ataque": grava o payload dentro da isca.
        payload.write_bytes(PAYLOAD_CONTENT)

        # 3. Aguarda o loop processar a ameaca.
        recebeu = loop.wait_for_rules(count=1, timeout=TIMEOUT_PROCESSAMENTO_S)
        if not resultado.add(
            "Loop reagiu dentro do timeout",
            recebeu,
            f"{TIMEOUT_PROCESSAMENTO_S}s | stats={loop.stats}",
        ):
            return resultado

        regras = loop.history[-1]
        resultado.yara_rule_path = regras.yara_rule_path
        resultado.firewall_rule_path = regras.firewall_rule_path
        yara_path = Path(regras.yara_rule_path)
        fw_path = Path(regras.firewall_rule_path)

        # Verificacao 1: o .yar existe em rules/
        resultado.add(
            "Regra .yar criada em rules/",
            yara_path.is_file() and yara_path.parent == rules_dir.resolve(),
            yara_path.name,
        )

        # Verificacao 2: a regra compila
        compilada = None
        try:
            compilada = yara.compile(filepath=str(yara_path))
            resultado.add("Regra YARA compila sem erros", True)
        except yara.Error as exc:
            resultado.add("Regra YARA compila sem erros", False, str(exc))

        # Verificacao 3: match exato contra o payload
        if compilada is not None:
            matches = compilada.match(str(payload))
            nomes = [m.rule for m in matches]
            resultado.add(
                "Match exato no payload",
                len(matches) == 1,
                f"regras casadas: {nomes or 'NENHUMA'}",
            )

            # Controle negativo. O arquivo vai para fora da isca de proposito:
            # escrever dentro do honeypot com o observer ligado dispararia um
            # novo IoC, que regravaria o script de firewall (o nome dele e
            # chaveado apenas pelo IP) no meio das verificacoes seguintes.
            with tempfile.TemporaryDirectory() as fora_da_isca:
                inocente = Path(fora_da_isca) / "arquivo_inocente_controle.bin"
                inocente.write_bytes(b"conteudo sem relacao com o payload simulado")
                resultado.add(
                    "Sem falso positivo em arquivo alheio",
                    compilada.match(str(inocente)) == [],
                )

        # Verificacao 4: script de firewall gerado
        resultado.add(
            "Script de firewall criado em rules/",
            fw_path.is_file() and fw_path.parent == rules_dir.resolve(),
            fw_path.name,
        )
        if fw_path.is_file():
            conteudo = fw_path.read_text(encoding="utf-8")
            resultado.add(
                "Script bloqueia o IP do IoC",
                regras.ioc.source_ip in conteudo and "add rule" in conteudo,
                f"IP {regras.ioc.source_ip}",
            )
            # O nome do .ps1 depende so do IP, entao qualquer outro IoC vindo
            # da mesma origem sobrescreve este arquivo. Confere que o conteudo
            # ainda e o do payload, e nao de um evento colateral.
            resultado.add(
                "Script referencia o payload correto",
                PAYLOAD_NAME in conteudo,
                f"esperado '{PAYLOAD_NAME}' no cabecalho",
            )

        # Nenhum IoC colateral deve ter entrado no ciclo.
        resultado.add(
            "Apenas o payload gerou regras",
            loop.stats.regras_geradas == 1,
            f"stats={loop.stats}",
        )

        return resultado

    finally:
        loop.stop()
        if cleanup:
            payload.unlink(missing_ok=True)
            for gerado in (resultado.yara_rule_path, resultado.firewall_rule_path):
                if gerado:
                    Path(gerado).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Simulacao de ataque end-to-end.")
    parser.add_argument(
        "--keep", action="store_true", help="Preserva payload e regras geradas."
    )
    args = parser.parse_args(argv)

    console = Console()
    console.rule("[bold red]SIMULACAO DE ATAQUE - DECEPTION LOOP[/bold red]")
    console.print(f"Payload: [yellow]{PAYLOAD_NAME}[/yellow]")
    console.print(f"Isca...: {PROJECT_ROOT / 'honeypot'}\n")

    inicio = time.monotonic()
    resultado = run_simulation(
        honeypot_dir=PROJECT_ROOT / "honeypot",
        templates_dir=PROJECT_ROOT / "src" / "templates",
        rules_dir=PROJECT_ROOT / "rules",
        cleanup=not args.keep,
    )
    decorrido = time.monotonic() - inicio

    tabela = Table(title="Verificacoes", title_justify="left")
    tabela.add_column("#", justify="right", style="dim")
    tabela.add_column("Verificacao")
    tabela.add_column("Resultado", justify="center")
    tabela.add_column("Detalhe", style="dim", overflow="fold")
    for i, check in enumerate(resultado.checks, 1):
        marca = "[green]PASSOU[/green]" if check.ok else "[bold red]FALHOU[/bold red]"
        tabela.add_row(str(i), check.nome, marca, check.detalhe)
    console.print(tabela)

    if resultado.yara_rule_path:
        console.print(f"\nRegra YARA...: {resultado.yara_rule_path}")
        console.print(f"Script bloqueio: {resultado.firewall_rule_path}")
    if args.keep:
        console.print("\n[yellow]--keep: artefatos preservados em rules/ e honeypot/[/yellow]")
    else:
        console.print("\n[dim]Artefatos de teste removidos.[/dim]")

    if resultado.passed:
        console.print(
            f"\n[bold green]SIMULACAO OK[/bold green] - "
            f"{len(resultado.checks)} verificacoes em {decorrido:.2f}s"
        )
        return 0

    console.print(
        f"\n[bold red]SIMULACAO FALHOU[/bold red] - "
        f"{len(resultado.failures())} de {len(resultado.checks)} verificacoes"
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())

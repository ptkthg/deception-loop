"""Deception Loop - CLI.

Ferramenta de automacao em seguranca que fecha o ciclo entre engano e
deteccao: monitora arquivos-isca, extrai IoCs e gera regras YARA e de
firewall automaticamente.

Subcomandos::

    python main.py monitor      # loop continuo com painel em tempo real
    python main.py simulate     # simulacao de ataque end-to-end
    python main.py list-rules   # inventario das regras geradas
"""

from __future__ import annotations

import argparse
import logging
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from rich.align import Align
from rich.console import Console, Group
from rich.live import Live
from rich.logging import RichHandler
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from src.bait.models import DEFAULT_SOURCE_IP, EventIoC
from src.engine.orchestrator import DeceptionLoopOrchestrator, GeneratedRules
from src.engine.rule_generator import (
    ALGOS_POR_TAMANHO,
    RuleGenerationError,
    RuleGenerator,
)
from src.engine.rule_index import TIPO_YARA, coletar_regras

BASE_DIR = Path(__file__).resolve().parent
HONEYPOT_DIR = BASE_DIR / "honeypot"
RULES_DIR = BASE_DIR / "rules"
TEMPLATES_DIR = BASE_DIR / "src" / "templates"

PLATAFORMAS = ["windows", "linux_iptables", "linux_nft"]
MAX_LINHAS_PAINEL = 12

console = Console()

BANNER = r"""
 ___                      _   _               _
|   \ ___ __ ___ _ __ _ _(_) (_)___ _ _      | |   ___  ___ _ __
| |) / -_) _/ -_) '_ \ __| |  / / _ \ ' \     | |__/ _ \/ _ \ '_ \
|___/\___\__\___| .__/\__|_| /_/\___/_||_|    |____\___/\___/ .__/
                |_|                                          |_|
"""


def banner() -> Panel:
    texto = Text(BANNER.strip("\n"), style="bold cyan")
    subtitulo = Text(
        "Deception-to-Detection Feedback Loop - resposta automatizada (SOAR)",
        style="dim",
    )
    return Panel(
        Align.center(Group(texto, Text(""), Align.center(subtitulo))),
        border_style="cyan",
        padding=(0, 2),
    )


# ======================================================================
# monitor
# ======================================================================
@dataclass
class LinhaEvento:
    hora: str
    arquivo: str
    tipo: str
    sha_curto: str
    yara: str
    firewall: str


class PainelMonitor:
    """Estado compartilhado entre a thread do watchdog e o render do Live."""

    def __init__(self, loop: DeceptionLoopOrchestrator, plataforma: str) -> None:
        self.loop = loop
        self.plataforma = plataforma
        self.linhas: list[LinhaEvento] = []
        self.descartes: list[str] = []
        self._lock = threading.Lock()
        self.inicio = time.monotonic()

    # -- callbacks (thread do observer) --------------------------------
    def ao_gerar_regra(self, regras: GeneratedRules) -> None:
        with self._lock:
            self.linhas.append(
                LinhaEvento(
                    hora=regras.ioc.timestamp[11:19],
                    arquivo=regras.ioc.file_name,
                    tipo=regras.ioc.event_type,
                    sha_curto=regras.ioc.sha256[:12],
                    yara=Path(regras.yara_rule_path).name,
                    firewall=Path(regras.firewall_rule_path).name,
                )
            )

    def ao_descartar(self, ioc: EventIoC, exc: Exception) -> None:
        with self._lock:
            self.descartes.append(f"{ioc.file_name}: {exc.__class__.__name__}")

    # -- render (thread principal) -------------------------------------
    def _tabela(self) -> Table:
        tabela = Table(
            title="IoCs processados", title_justify="left",
            expand=True, border_style="dim",
        )
        tabela.add_column("Hora", style="dim", no_wrap=True)
        tabela.add_column("Arquivo", style="yellow", overflow="fold")
        tabela.add_column("Evento", no_wrap=True)
        tabela.add_column("SHA256", style="magenta", no_wrap=True)
        tabela.add_column("Regra YARA", style="green", overflow="fold")
        tabela.add_column("Firewall", style="green", overflow="fold")

        with self._lock:
            recentes = self.linhas[-MAX_LINHAS_PAINEL:]
            total = len(self.linhas)

        if not recentes:
            tabela.add_row("--", "[dim]aguardando eventos na isca...[/dim]", "", "", "", "")
        for linha in recentes:
            cor = "red" if linha.tipo == "created" else "yellow"
            tabela.add_row(
                linha.hora, linha.arquivo, f"[{cor}]{linha.tipo}[/{cor}]",
                f"{linha.sha_curto}...", linha.yara, linha.firewall,
            )
        if total > len(recentes):
            tabela.caption = f"exibindo os {len(recentes)} mais recentes de {total}"
        return tabela

    def _rodape(self) -> Panel:
        stats = self.loop.stats
        decorrido = time.monotonic() - self.inicio
        with self._lock:
            descartes = len(self.descartes)

        estado = "[bold green]ATIVO[/bold green]" if self.loop.is_running() else "[red]PARADO[/red]"
        corpo = (
            f"{estado}   "
            f"IoCs: [bold]{stats.iocs_recebidos}[/bold]   "
            f"Regras geradas: [bold green]{stats.regras_geradas}[/bold green]   "
            f"Vazios descartados: [dim]{descartes}[/dim]   "
            f"Falhas: [bold red]{stats.falhas}[/bold red]   "
            f"Tempo: {decorrido:0.0f}s"
        )
        return Panel(corpo, border_style="cyan", padding=(0, 1))

    def render(self) -> Group:
        cabecalho = Panel(
            f"Isca......: [yellow]{self.loop.monitor.honeypot_dir}[/yellow]\n"
            f"Regras....: [green]{self.loop.rules_dir}[/green]\n"
            f"Plataforma: {self.plataforma}    "
            f"IP de origem: {self.loop.monitor.source_ip}",
            title="Configuracao", title_align="left",
            border_style="dim", padding=(0, 1),
        )
        return Group(cabecalho, self._tabela(), self._rodape())


def cmd_monitor(args: argparse.Namespace) -> int:
    loop = DeceptionLoopOrchestrator(
        honeypot_dir=args.honeypot_dir,
        templates_dir=TEMPLATES_DIR,
        rules_dir=args.rules_dir,
        platform_target=args.platform,
        source_ip=args.source_ip,
    )
    painel = PainelMonitor(loop, args.platform)
    loop.register_rule_callback(painel.ao_gerar_regra)
    loop.register_error_callback(painel.ao_descartar)

    console.print(banner())
    console.print("[dim]Ctrl+C para encerrar.[/dim]\n")

    loop.start()
    fim = time.monotonic() + args.duration if args.duration > 0 else None
    try:
        with Live(painel.render(), console=console, refresh_per_second=4) as live:
            while fim is None or time.monotonic() < fim:
                time.sleep(0.25)
                live.update(painel.render())
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrompido pelo usuario.[/yellow]")
    finally:
        loop.stop()

    stats = loop.stats
    console.print(
        Panel(
            f"IoCs recebidos....: {stats.iocs_recebidos}\n"
            f"Regras geradas....: {stats.regras_geradas}\n"
            f"Vazios descartados: {stats.descartados_vazios}\n"
            f"Falhas............: {stats.falhas}",
            title="Resumo da sessao", title_align="left",
            border_style="cyan", padding=(0, 1),
        )
    )
    return 0


# ======================================================================
# simulate
# ======================================================================
def cmd_simulate(args: argparse.Namespace) -> int:
    from tests.simulate_attack import PAYLOAD_NAME, run_simulation

    console.print(banner())
    console.rule("[bold red]SIMULACAO DE ATAQUE[/bold red]")
    console.print(f"Payload: [yellow]{PAYLOAD_NAME}[/yellow]")
    console.print(f"Isca...: {args.honeypot_dir}\n")

    inicio = time.monotonic()
    resultado = run_simulation(
        honeypot_dir=args.honeypot_dir,
        templates_dir=TEMPLATES_DIR,
        rules_dir=args.rules_dir,
        cleanup=not args.keep,
    )
    decorrido = time.monotonic() - inicio

    tabela = Table(title="Verificacoes", title_justify="left", expand=True)
    tabela.add_column("#", justify="right", style="dim", no_wrap=True)
    tabela.add_column("Verificacao")
    tabela.add_column("Resultado", justify="center", no_wrap=True)
    tabela.add_column("Detalhe", style="dim", overflow="fold")
    for i, check in enumerate(resultado.checks, 1):
        marca = "[green]PASSOU[/green]" if check.ok else "[bold red]FALHOU[/bold red]"
        tabela.add_row(str(i), check.nome, marca, check.detalhe)
    console.print(tabela)

    if resultado.yara_rule_path:
        console.print(f"\nRegra YARA.....: {resultado.yara_rule_path}")
        console.print(f"Script bloqueio: {resultado.firewall_rule_path}")
    console.print(
        "\n[yellow]--keep: artefatos preservados.[/yellow]"
        if args.keep
        else "\n[dim]Artefatos de teste removidos.[/dim]"
    )

    if resultado.passed:
        console.print(
            Panel(
                f"[bold green]SIMULACAO OK[/bold green] - "
                f"{len(resultado.checks)} verificacoes em {decorrido:.2f}s",
                border_style="green", padding=(0, 1),
            )
        )
        return 0

    console.print(
        Panel(
            f"[bold red]SIMULACAO FALHOU[/bold red] - "
            f"{len(resultado.failures())} de {len(resultado.checks)} verificacoes",
            border_style="red", padding=(0, 1),
        )
    )
    return 1


# ======================================================================
# list-rules
# ======================================================================
def cmd_from_hash(args: argparse.Namespace) -> int:
    """Gera regras a partir de hashes vindos de fora, sem passar pela isca."""
    gerador = RuleGenerator(TEMPLATES_DIR, args.rules_dir)

    try:
        if args.arquivo:
            entradas = gerador.ler_lista_de_iocs(args.arquivo)
            if not entradas:
                console.print(
                    f"[yellow]Nenhum IoC encontrado em {args.arquivo}.[/yellow]"
                )
                return 1
        else:
            entradas = [(args.hash, args.size, args.name)]
    except RuleGenerationError as exc:
        console.print(f"[bold red]Erro:[/bold red] {exc}")
        return 1

    tabela = Table(title="Regras geradas a partir de IoCs externos",
                   title_justify="left")
    tabela.add_column("Hash", style="magenta", no_wrap=True)
    tabela.add_column("Algo", no_wrap=True)
    tabela.add_column("Tamanho", justify="right", no_wrap=True)
    tabela.add_column("Resultado", overflow="fold")

    gerados = falhas = 0
    for valor, tamanho, nome in entradas:
        try:
            caminho = gerador.gerar_regra_de_hash(valor, tamanho, nome)
        except RuleGenerationError as exc:
            falhas += 1
            tabela.add_row(
                valor[:20] + ("..." if len(valor) > 20 else ""),
                "-", "-", f"[red]{exc}[/red]",
            )
            continue
        gerados += 1
        algo = ALGOS_POR_TAMANHO.get(len(valor.strip()), "?")
        tabela.add_row(
            f"{valor.strip().lower()[:20]}...",
            algo,
            str(tamanho) if tamanho else "[dim]qualquer[/dim]",
            f"[green]{Path(caminho).name}[/green]",
        )

    console.print(tabela)
    if not any(t for _, t, _ in entradas):
        console.print(
            "\n[dim]Sem o tamanho informado, a regra continua correta mas a "
            "varredura fica mais lenta: o YARA precisa calcular o hash de todo "
            "arquivo, em vez de descartar pelo tamanho antes.[/dim]"
        )
    console.print(
        f"\n[bold]{gerados}[/bold] regra(s) gerada(s)"
        + (f", [bold red]{falhas}[/bold red] falha(s)" if falhas else "")
        + f" em {args.rules_dir}"
    )
    return 0 if gerados and not falhas else 1


def cmd_list_rules(args: argparse.Namespace) -> int:
    rules_dir: Path = args.rules_dir
    if not rules_dir.is_dir():
        console.print(f"[yellow]Diretorio de regras inexistente: {rules_dir}[/yellow]")
        return 1

    registros = coletar_regras(rules_dir)
    if not registros:
        console.print(
            Panel(
                f"Nenhuma regra encontrada em [green]{rules_dir}[/green].\n\n"
                "Gere regras com [bold]python main.py monitor[/bold] "
                "ou [bold]python main.py simulate --keep[/bold].",
                title="Inventario vazio", title_align="left",
                border_style="yellow", padding=(0, 1),
            )
        )
        return 0

    # Sem expand=True: o SHA256 e longo e roubaria a largura das demais
    # colunas, espremendo o nome da regra a poucos caracteres.
    tabela = Table(title=f"Regras geradas em {rules_dir}", title_justify="left")
    tabela.add_column("Nome da Regra", style="bold cyan", no_wrap=True)
    tabela.add_column("Tipo", no_wrap=True)
    tabela.add_column("SHA256 alvo", style="magenta", no_wrap=True)
    tabela.add_column("IP bloqueado", style="red", no_wrap=True)
    tabela.add_column("Data de Criacao", style="dim", no_wrap=True)

    for reg in registros:
        cor_tipo = "green" if reg.eh_yara else "blue"
        sha = f"{reg.sha256[:16]}..." if len(reg.sha256) > 16 else (reg.sha256 or "-")
        tabela.add_row(
            reg.nome,
            f"[{cor_tipo}]{reg.tipo}[/{cor_tipo}]",
            sha,
            reg.ip or "-",
            reg.criada_em.replace("T", " ")[:19],
        )

    console.print(tabela)
    yara_qtd = sum(1 for r in registros if r.tipo == TIPO_YARA)
    console.print(
        f"\n[dim]Total: {len(registros)} artefato(s) - "
        f"{yara_qtd} YARA, {len(registros) - yara_qtd} firewall.[/dim]"
    )
    return 0


# ======================================================================
# CLI
# ======================================================================
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python main.py",
        description=(
            "Deception Loop - monitora arquivos-isca, extrai IoCs e gera "
            "regras YARA e de firewall automaticamente."
        ),
        epilog=(
            "Exemplos:\n"
            "  python main.py monitor\n"
            "  python main.py monitor --source-ip 10.0.0.66 --platform linux_iptables\n"
            "  python main.py simulate --keep\n"
            "  python main.py list-rules\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Log em modo debug.")
    parser.add_argument(
        "--rules-dir", type=Path, default=RULES_DIR,
        help="Diretorio das regras geradas (padrao: rules/).",
    )
    parser.add_argument(
        "--honeypot-dir", type=Path, default=HONEYPOT_DIR,
        help="Diretorio da isca (padrao: honeypot/).",
    )

    sub = parser.add_subparsers(dest="comando", metavar="<comando>")

    p_mon = sub.add_parser(
        "monitor", help="Inicia o loop continuo com painel em tempo real."
    )
    p_mon.add_argument(
        "--source-ip", default=DEFAULT_SOURCE_IP,
        help=f"IP de origem atribuido aos IoCs (padrao: {DEFAULT_SOURCE_IP}).",
    )
    p_mon.add_argument(
        "--platform", default="windows", choices=PLATAFORMAS,
        help="Plataforma alvo dos scripts de bloqueio (padrao: windows).",
    )
    p_mon.add_argument(
        "--duration", type=float, default=0.0,
        help="Segundos de execucao. 0 = ate Ctrl+C (padrao).",
    )
    p_mon.set_defaults(func=cmd_monitor)

    p_sim = sub.add_parser("simulate", help="Executa a simulacao de ataque end-to-end.")
    p_sim.add_argument(
        "--keep", action="store_true",
        help="Preserva o payload e as regras geradas para inspecao.",
    )
    p_sim.set_defaults(func=cmd_simulate)

    p_hash = sub.add_parser(
        "from-hash",
        help="Gera regras a partir de hashes externos (feed, relatorio, colega).",
        description=(
            "Converte IoCs de origem externa em regras YARA. Aceita MD5, SHA1 "
            "e SHA256, inferindo o algoritmo pelo comprimento."
        ),
    )
    grupo = p_hash.add_mutually_exclusive_group(required=True)
    grupo.add_argument("--hash", help="Hash do arquivo (32, 40 ou 64 digitos hex).")
    grupo.add_argument(
        "--arquivo", type=Path,
        help="Lista de IoCs (um por linha: hash[,tamanho[,nome]]).",
    )
    p_hash.add_argument(
        "--size", type=int,
        help="Tamanho em bytes. Opcional, mas acelera muito a varredura: sem "
             "ele o YARA calcula o hash de todo arquivo, em vez de descartar "
             "pelo tamanho antes.",
    )
    p_hash.add_argument("--name", help="Nome conhecido da amostra, para o meta.")
    p_hash.set_defaults(func=cmd_from_hash)

    p_list = sub.add_parser("list-rules", help="Inventario das regras ja geradas.")
    p_list.set_defaults(func=cmd_list_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(message)s",
        handlers=[RichHandler(console=console, rich_tracebacks=True, show_path=False)],
    )

    if not getattr(args, "func", None):
        console.print(banner())
        parser.print_help()
        return 1

    try:
        return args.func(args)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrompido pelo usuario.[/yellow]")
        return 130


if __name__ == "__main__":
    # Mesma protecao do demo_recording.py: esta e a CLI, nao o app web. Se for
    # apontada como arquivo principal de um deploy, entrega o painel em vez de
    # uma pagina em branco.
    from src.ui.runtime import rodando_no_streamlit

    if rodando_no_streamlit():
        # Importa o painel so aqui: carregar o Streamlit no caminho de CLI
        # faria a saida do terminal vir suja de avisos de contexto ausente.
        import app as _painel

        _painel.main()
    else:
        sys.exit(main())

"""Demonstracao visual do Deception Loop para gravacao de tela ou GIF.

Roteiro pausado e colorido que mostra o ciclo completo: isca tocada, IoC
extraido, regras geradas e validadas. Os dados exibidos sao **reais** — o
arquivo-isca e criado de fato, o SHA256 e calculado do conteudo em disco e as
regras saem do proprio motor do projeto. Nada e encenado com valores ficticios.

Uso::

    python demo_recording.py            # limpa os artefatos ao final
    python demo_recording.py --keep     # preserva a isca e as regras geradas
    python demo_recording.py --rapido   # pausas curtas, para conferir o roteiro
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from src.bait.monitor import compute_sha256  # noqa: E402
from src.engine.orchestrator import DeceptionLoopOrchestrator  # noqa: E402

HONEYPOT_DIR = BASE_DIR / "honeypot"
RULES_DIR = BASE_DIR / "rules"
TEMPLATES_DIR = BASE_DIR / "src" / "templates"

ISCA = "credenciais_acesso_banco.xlsx"

# Cabecalho de arquivo ZIP: e o que um .xlsx real tem nos primeiros bytes.
# O resto e texto inofensivo; nada aqui e executavel nem contem credencial real.
CONTEUDO_ISCA = (
    b"PK\x03\x04\x14\x00\x06\x00"
    b"[PLANILHA-ISCA] Deception Loop - conteudo ficticio para demonstracao.\n"
    b"Nenhuma credencial real. Qualquer acesso a este arquivo gera um alerta.\n"
)

console = Console()

# Pausas do roteiro (segundos). Ajustadas para leitura confortavel em video.
PAUSA_CURTA = 1.5
PAUSA_MEDIA = 2.0
PAUSA_LONGA = 2.5


class Ritmo:
    """Controla as pausas do roteiro (modo rapido encurta tudo)."""

    def __init__(self, rapido: bool = False) -> None:
        self.fator = 0.12 if rapido else 1.0

    def __call__(self, segundos: float) -> None:
        time.sleep(segundos * self.fator)


# ======================================================================
# Blocos visuais
# ======================================================================
def contagem_regressiva(pausa: Ritmo, segundos: int = 5) -> None:
    """Da tempo de iniciar o gravador de tela antes da acao comecar."""
    console.clear()
    console.print()
    console.print(
        Panel(
            Align.center(
                Group(
                    Text("PREPARANDO DEMONSTRACAO", style="bold cyan"),
                    Text(""),
                    Text("Inicie a gravacao de tela agora.", style="dim"),
                )
            ),
            border_style="cyan",
            padding=(1, 4),
        )
    )
    console.print()

    for restante in range(segundos, 0, -1):
        cor = "red" if restante <= 2 else ("yellow" if restante <= 3 else "cyan")
        console.print(
            Align.center(Text(f"  {restante}  ", style=f"bold {cor} reverse")),
            end="\r",
        )
        time.sleep(1.0 * pausa.fator)
    console.print(Align.center(Text("  GRAVANDO  ", style="bold white on red")))
    pausa(PAUSA_CURTA)
    console.clear()


def cabecalho() -> None:
    banner = Text.from_markup(
        "[bold cyan]DECEPTION LOOP[/bold cyan]  "
        "[dim]|[/dim]  [bold white]PURPLE TEAM AUTOMATED SOAR[/bold white]"
    )
    subtitulo = Text(
        "Deteccao por engano com resposta automatizada: da isca a regra de defesa",
        style="dim",
    )
    console.print()
    console.print(
        Panel(
            Align.center(Group(banner, Text(""), Align.center(subtitulo))),
            border_style="cyan",
            padding=(1, 2),
        )
    )


def contexto(pausa: Ritmo) -> None:
    console.print()
    console.print(Rule("[bold]1. AMBIENTE MONITORADO[/bold]", style="cyan"))
    console.print()

    tabela = Table(show_header=False, box=None, padding=(0, 2))
    tabela.add_column(style="cyan", no_wrap=True)
    tabela.add_column(style="white")
    tabela.add_row("Diretorio-isca", str(HONEYPOT_DIR))
    tabela.add_row("Saida de regras", str(RULES_DIR))
    tabela.add_row("Arquivo-isca", f"[yellow]{ISCA}[/yellow]")
    tabela.add_row("Estado", "[green]vigilancia ativa[/green]")
    console.print(tabela)
    console.print()
    console.print(
        "  [dim]Ninguem autorizado tem motivo para abrir este arquivo.[/dim]\n"
        "  [dim]Por isso qualquer interacao e, por definicao, suspeita.[/dim]"
    )
    pausa(PAUSA_LONGA)


def alerta_intrusao(pausa: Ritmo) -> None:
    console.print()
    console.print(Rule("[bold red]2. INTRUSAO DETECTADA[/bold red]", style="red"))
    console.print()
    console.print(
        Panel(
            Group(
                Text.from_markup("[bold red]ALERTA[/bold red]  [white]Acesso nao autorizado ao arquivo-isca[/white]"),
                Text(""),
                Text.from_markup(f"  Arquivo...: [yellow]honeypot/{ISCA}[/yellow]"),
                Text.from_markup("  Acao......: [red]escrita / exfiltracao[/red]"),
                Text.from_markup("  Severidade: [bold red]ALTA[/bold red]"),
            ),
            border_style="red",
            title="[bold red]HONEYPOT TRIGGER[/bold red]",
            title_align="left",
            padding=(1, 2),
        )
    )
    pausa(PAUSA_MEDIA)


def processar(pausa: Ritmo, coletor: list[Path]) -> str:
    """Executa o ciclo real e devolve o SHA256 do arquivo-isca.

    ``coletor`` recebe os caminhos gerados assim que existem, e nao apenas no
    retorno: um Ctrl+C no meio do roteiro precisa conseguir limpa-los.
    """
    console.print()
    console.print(Rule("[bold]3. RESPOSTA AUTOMATIZADA[/bold]", style="cyan"))
    console.print()

    alvo = HONEYPOT_DIR / ISCA
    alvo.unlink(missing_ok=True)  # execucao anterior nao pode mascarar o evento

    loop = DeceptionLoopOrchestrator(
        honeypot_dir=HONEYPOT_DIR,
        templates_dir=TEMPLATES_DIR,
        rules_dir=RULES_DIR,
        platform_target="windows",
    )
    # Registra tudo o que o loop gerar, aconteca o que acontecer daqui pra frente.
    loop.register_rule_callback(
        lambda r: coletor.extend((Path(r.yara_rule_path), Path(r.firewall_rule_path)))
    )

    try:
        return _executar_ciclo(loop, alvo, pausa)
    finally:
        # A thread do observer precisa morrer mesmo se o roteiro for interrompido.
        loop.stop()


def _executar_ciclo(
    loop: DeceptionLoopOrchestrator, alvo: Path, pausa: Ritmo
) -> str:
    with Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=32, complete_style="cyan", finished_style="green"),
        console=console,
        transient=False,
    ) as progresso:
        t1 = progresso.add_task("[cyan]Ativando monitoramento da isca...", total=1)
        loop.start()
        pausa(PAUSA_CURTA)
        progresso.update(t1, completed=1, description="[green]Monitoramento ativo")

        t2 = progresso.add_task("[cyan]Aguardando contato com a isca...", total=1)
        inicio = time.monotonic()
        alvo.write_bytes(CONTEUDO_ISCA)
        detectou = loop.wait_for_rules(1, timeout=10.0)
        reacao = time.monotonic() - inicio
        progresso.update(
            t2, completed=1,
            description="[green]Isca tocada - evento capturado" if detectou
            else "[red]Nenhum evento capturado",
        )
        pausa(PAUSA_CURTA)

        t3 = progresso.add_task("[cyan]Extraindo IoC e calculando SHA256...", total=1)
        pausa(PAUSA_CURTA)
        progresso.update(t3, completed=1, description="[green]Identificacao unica extraida")

        t4 = progresso.add_task("[cyan]Gerando e validando regras de defesa...", total=1)
        pausa(PAUSA_CURTA)
        progresso.update(t4, completed=1, description="[green]Regras geradas e validadas")

    if not detectou:
        console.print(
            "\n  [bold red]A deteccao nao ocorreu no tempo esperado.[/bold red]\n"
            "  [dim]Verifique se o diretorio da isca esta acessivel.[/dim]"
        )
        return ""

    regras = loop.history[-1]
    ioc = regras.ioc
    gerados = [Path(regras.yara_rule_path), Path(regras.firewall_rule_path)]

    console.print()
    tabela = Table(show_header=False, box=None, padding=(0, 2))
    tabela.add_column(style="cyan", no_wrap=True)
    tabela.add_column(style="white", overflow="fold")
    tabela.add_row("Arquivo", f"[yellow]{ioc.file_name}[/yellow]")
    tabela.add_row("Tamanho", f"{ioc.file_size} bytes")
    tabela.add_row("SHA256", f"[magenta]{ioc.sha256}[/magenta]")
    tabela.add_row("Origem", ioc.source_ip)
    tabela.add_row("Detectado as", ioc.timestamp[11:19])
    tabela.add_row(
        "Tempo de reacao",
        f"[bold green]{reacao:.2f}s[/bold green]  [dim]da isca tocada as regras em disco[/dim]",
    )
    console.print(tabela)
    console.print()
    console.print("  [green]+[/green] Assinatura de antivirus  [dim]->[/dim] "
                  f"[green]{gerados[0].name}[/green]")
    console.print("  [green]+[/green] Bloqueio de firewall     [dim]->[/dim] "
                  f"[green]{gerados[1].name}[/green]")
    pausa(PAUSA_LONGA)

    return ioc.sha256


def exibir_regra(caminho: Path, pausa: Ritmo) -> None:
    """Mostra a regra YARA realmente gravada em disco."""
    if not caminho.is_file():
        return
    console.print()
    console.print(Rule("[bold]4. REGRA GERADA[/bold]", style="cyan"))
    console.print()
    console.print(
        Panel(
            caminho.read_text(encoding="utf-8").strip(),
            border_style="green",
            title=f"[green]{caminho.name}[/green]",
            title_align="left",
            padding=(1, 2),
        )
    )
    console.print(
        "  [dim]A condicao usa o hash do conteudo: a regra detecta copias "
        "deste arquivo\n  mesmo que o invasor troque o nome.[/dim]"
    )
    pausa(PAUSA_LONGA)


def validar(pausa: Ritmo) -> bool:
    """Roda a suite de verificacao real da aplicacao."""
    console.print()
    console.print(Rule("[bold]5. VALIDACAO END-TO-END[/bold]", style="cyan"))
    console.print()
    console.print("  [dim]$ python main.py simulate[/dim]\n")
    pausa(PAUSA_CURTA)

    # sys.executable garante o mesmo interpretador que roda esta demo: se o
    # rich importou aqui, este Python tem as dependencias do projeto.
    resultado = subprocess.run(
        [sys.executable, str(BASE_DIR / "main.py"), "simulate"],
        cwd=str(BASE_DIR),
    )
    pausa(PAUSA_MEDIA)
    return resultado.returncode == 0


def conclusao(ok: bool, pausa: Ritmo) -> None:
    console.print()
    if ok:
        corpo = Group(
            Text.from_markup("[bold green]DEMONSTRACAO CONCLUIDA[/bold green]"),
            Text(""),
            Text.from_markup("  [green]OK[/green]  Isca tocada e evento capturado"),
            Text.from_markup("  [green]OK[/green]  IoC extraido com SHA256 real"),
            Text.from_markup("  [green]OK[/green]  Regra YARA gerada e compilada"),
            Text.from_markup("  [green]OK[/green]  Script de bloqueio gerado"),
            Text(""),
            Text.from_markup(
                "[bold white]Pode parar a gravacao.[/bold white]"
            ),
        )
        console.print(Panel(corpo, border_style="green", padding=(1, 3)))
    else:
        console.print(
            Panel(
                Text.from_markup(
                    "[bold yellow]DEMONSTRACAO ENCERRADA COM PENDENCIAS[/bold yellow]\n\n"
                    "Parte do fluxo nao concluiu. Rode [bold]pytest[/bold] para "
                    "diagnosticar antes de gravar."
                ),
                border_style="yellow",
                padding=(1, 3),
            )
        )
    pausa(PAUSA_CURTA)


# ======================================================================
# Orquestracao do roteiro
# ======================================================================
def limpar(gerados: list[Path]) -> None:
    """Remove os artefatos criados pela demonstracao."""
    (HONEYPOT_DIR / ISCA).unlink(missing_ok=True)
    for caminho in gerados:
        try:
            caminho.unlink(missing_ok=True)
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Demonstracao visual do Deception Loop para gravacao de tela."
    )
    parser.add_argument(
        "--keep", action="store_true",
        help="Preserva o arquivo-isca e as regras geradas pela demonstracao.",
    )
    parser.add_argument(
        "--rapido", action="store_true",
        help="Encurta as pausas (para conferir o roteiro sem gravar).",
    )
    parser.add_argument(
        "--sem-contagem", action="store_true",
        help="Pula a contagem regressiva inicial.",
    )
    args = parser.parse_args(argv)

    pausa = Ritmo(args.rapido)
    gerados: list[Path] = []

    try:
        if not args.sem_contagem:
            contagem_regressiva(pausa)

        cabecalho()
        contexto(pausa)
        alerta_intrusao(pausa)
        processar(pausa, gerados)
        if gerados:
            exibir_regra(gerados[0], pausa)
        # O script de firewall e nomeado apenas pelo IP de origem, entao o
        # 'main.py simulate' que roda a seguir gera o mesmo nome e apaga o da
        # demo na propria limpeza. Guardamos o conteudo para repor no --keep.
        salvos = [(c, c.read_bytes()) for c in gerados if args.keep and c.is_file()]

        ok = validar(pausa) and bool(gerados)

        for caminho, conteudo in salvos:
            if not caminho.is_file():
                caminho.write_bytes(conteudo)

        conclusao(ok, pausa)
        return 0 if ok else 1

    except KeyboardInterrupt:
        console.print()
        console.print(
            Panel(
                Text.from_markup(
                    "[yellow]Demonstracao interrompida pelo usuario.[/yellow]\n"
                    "[dim]Os artefatos de teste foram removidos.[/dim]"
                ),
                border_style="yellow",
                padding=(0, 2),
            )
        )
        return 130

    finally:
        if args.keep:
            console.print(
                f"\n[dim]--keep: isca e regras preservadas em "
                f"honeypot/ e rules/.[/dim]"
            )
        else:
            limpar(gerados)


if __name__ == "__main__":
    # Este arquivo e um roteiro de terminal, nao um app Streamlit. Se alguem
    # o apontar como "Main file path" num deploy, rodar assim mostraria uma
    # pagina em branco (nenhum elemento Streamlit e criado) enquanto a saida
    # em texto iria so para o log. Nesse caso, delegamos para o painel.
    from src.ui.runtime import rodando_no_streamlit

    if rodando_no_streamlit():
        # Importa o painel so aqui: carregar o Streamlit no caminho de CLI
        # faria a saida do terminal vir suja de avisos de contexto ausente.
        import app as _painel

        _painel.main()
    else:
        sys.exit(main())

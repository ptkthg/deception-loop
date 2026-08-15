"""Inicializador do painel web do Deception Loop.

Resolve os dois tropecos mais comuns ao subir o painel:

1. ``streamlit`` nao esta no PATH quando o venv nao foi ativado;
2. ``python`` resolve para o Python do sistema (3.14, sem as dependencias)
   em vez do interpretador do venv.

Este script localiza o interpretador correto e delega para ele, de modo que
funciona tanto com o venv ativado quanto sem ativar nada::

    python run_app.py
    .\\venv\\Scripts\\python.exe run_app.py
    python run_app.py --server.port 8600     # argumentos extras vao para o Streamlit
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
APP = BASE_DIR / "app.py"
DEPENDENCIAS = ("streamlit", "watchdog", "jinja2", "yara", "rich")


def _candidatos_de_interpretador() -> list[Path]:
    """Interpretadores a testar, do mais provavel ao menos.

    ``sys.executable`` vem primeiro para honrar um venv ja ativado, mas nao
    da para confiar so nele: quem roda ``python run_app.py`` sem ativar o venv
    cai no Python do sistema, que nao tem as dependencias instaladas.
    """
    nomes = ["python.exe", "python"] if os.name == "nt" else ["python3", "python"]
    subdir = "Scripts" if os.name == "nt" else "bin"

    candidatos = [Path(sys.executable)]
    for venv in ("venv", ".venv", "env"):
        for nome in nomes:
            candidatos.append(BASE_DIR / venv / subdir / nome)

    # Remove duplicatas preservando a ordem.
    vistos: set[str] = set()
    unicos: list[Path] = []
    for c in candidatos:
        chave = str(c).lower()
        if chave not in vistos:
            vistos.add(chave)
            unicos.append(c)
    return unicos


def dependencias_faltando(interpretador: Path) -> list[str] | None:
    """Modulos ausentes no interpretador, ou ``None`` se ele nem executa."""
    codigo = (
        "import importlib.util, json, sys;"
        f"mods = {list(DEPENDENCIAS)!r};"
        "print(json.dumps([m for m in mods "
        "if importlib.util.find_spec(m) is None]))"
    )
    try:
        proc = subprocess.run(
            [str(interpretador), "-c", codigo],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    import json

    try:
        return json.loads(proc.stdout.strip() or "[]")
    except ValueError:
        return None


def escolher_interpretador() -> tuple[Path | None, dict[str, list[str]]]:
    """Primeiro interpretador com todas as dependencias. Devolve tambem o diagnostico."""
    diagnostico: dict[str, list[str]] = {}
    for candidato in _candidatos_de_interpretador():
        if not candidato.exists():
            continue
        faltando = dependencias_faltando(candidato)
        if faltando is None:
            diagnostico[str(candidato)] = ["<nao executou>"]
            continue
        diagnostico[str(candidato)] = faltando
        if not faltando:
            return candidato, diagnostico
    return None, diagnostico


def _erro_sem_interpretador(diagnostico: dict[str, list[str]]) -> int:
    print("ERRO: nenhum interpretador com as dependencias do painel foi encontrado.\n")
    print("Interpretadores testados:")
    for caminho, faltando in diagnostico.items():
        print(f"  - {caminho}")
        print(f"      faltando: {', '.join(faltando) or 'nada'}")
    print("\nPara criar o ambiente do zero (Python 3.12 ou 3.13, 64 bits):")
    if os.name == "nt":
        print("  python -m venv venv")
        print("  .\\venv\\Scripts\\python.exe -m pip install -r requirements.txt")
    else:
        print("  python3 -m venv venv")
        print("  ./venv/bin/python -m pip install -r requirements.txt")
    return 1


def _padroes_locais(extras: list[str]) -> list[str]:
    """Flags que so fazem sentido rodando na sua maquina.

    Ficam aqui, e nao no ``.streamlit/config.toml``, porque aquele arquivo
    tambem e lido pelo Streamlit Community Cloud — onde amarrar o servidor a
    127.0.0.1 deixaria o app inacessivel pelo proxy da plataforma.

    Qualquer flag que o chamador ja tenha passado e respeitada.
    """
    padroes: list[str] = []
    if not any(a.startswith("--server.address") for a in extras):
        # Restringe o painel a esta maquina: ele expoe detalhes de deteccao
        # e o conteudo das regras geradas.
        padroes += ["--server.address", "127.0.0.1"]
    if not any(a.startswith("--server.headless") for a in extras):
        # Local tem navegador para abrir; servidor nao.
        padroes += ["--server.headless", "false"]
    return padroes


def _porta_escolhida(extras: list[str], padrao: str = "8501") -> str:
    """Le a porta de um ``--server.port`` passado na linha de comando.

    Sem isso o banner anunciaria sempre 8501, mesmo com a porta trocada.
    """
    for i, arg in enumerate(extras):
        if arg == "--server.port" and i + 1 < len(extras):
            return extras[i + 1]
        if arg.startswith("--server.port="):
            return arg.split("=", 1)[1]
    return padrao


def main(argv: list[str] | None = None) -> int:
    extras = list(sys.argv[1:] if argv is None else argv)

    if not APP.is_file():
        print(f"ERRO: app.py nao encontrado em {BASE_DIR}")
        return 1

    interpretador, diagnostico = escolher_interpretador()
    if interpretador is None:
        return _erro_sem_interpretador(diagnostico)

    comando = [
        str(interpretador), "-m", "streamlit", "run", str(APP),
        *_padroes_locais(extras), *extras,
    ]

    print("=" * 68)
    print(" Deception Loop - painel web")
    print("=" * 68)
    print(f" Interpretador: {interpretador}")
    print(f" Aplicacao....: {APP}")
    print(f" Endereco.....: http://localhost:{_porta_escolhida(extras)}")
    print(" Encerrar.....: Ctrl+C")
    print("=" * 68)
    print()

    try:
        # cwd na raiz do projeto para que o Streamlit encontre .streamlit/config.toml
        # e para que os imports de src/ funcionem.
        return subprocess.run(comando, cwd=str(BASE_DIR)).returncode
    except KeyboardInterrupt:
        print("\nPainel encerrado pelo usuario.")
        return 0
    except OSError as exc:
        print(f"ERRO ao iniciar o Streamlit: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

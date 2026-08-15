"""Grava um video do painel web do Deception Loop em uso.

Sobe o Streamlit (se preciso), dirige o navegador com Playwright seguindo um
roteiro de cinco cenas e salva o video em ``media/``. As pausas entre acoes
existem para o video ficar legivel: sem elas o Streamlit responde rapido
demais para o olho acompanhar.

Uso::

    python record_web_demo.py
    python record_web_demo.py --visivel     # mostra o navegador durante a gravacao
    python record_web_demo.py --fhd         # grava em 1920x1080
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MEDIA_DIR = BASE_DIR / "media"
DESTINO = MEDIA_DIR / "demo_streamlit_deception_loop.webm"

# Porta dedicada a gravacao. O estado do painel (monitoramento ligado, eventos
# capturados) vive num @st.cache_resource, ou seja, e global ao PROCESSO do
# servidor e nao por aba do navegador. Reaproveitar um servidor ja em uso
# gravaria um video partindo de um estado sujo — o botao "Ativar monitoramento"
# nem existiria, porque ja estaria ligado. Subir o nosso garante cena limpa.
PORTA_PADRAO = 8599

# Rotulos reais da interface. Se algum mudar em app.py, o clique falha e o
# script avisa, em vez de gravar um video de tela parada.
BTN_ATIVAR = "Ativar monitoramento"
BTN_SIMULAR = "Simular Invasao em 1 Clique"
ABA_PAINEL = "Painel Principal"
ABA_TIMELINE = "Linha do Tempo"
ABA_PROTECOES = "Protecoes Criadas"
LAB = "DESIGN SYSTEM LAB"

PAUSA_CURTA = 1500
PAUSA = 2000
PAUSA_LONGA = 3000


# ======================================================================
# Servidor
# ======================================================================
def servidor_no_ar(porta: int, timeout: float = 3.0) -> bool:
    try:
        url = f"http://127.0.0.1:{porta}/_stcore/health"
        with urllib.request.urlopen(url, timeout=timeout) as resposta:
            return resposta.status == 200
    except (urllib.error.URLError, OSError):
        return False


def subir_servidor(porta: int) -> subprocess.Popen | None:
    """Inicia um painel limpo em segundo plano e espera ficar saudavel."""
    print(f"  Iniciando servidor de gravacao na porta {porta}...")
    processo = subprocess.Popen(
        # headless: quem abre o navegador de verdade e o Playwright.
        [
            sys.executable, str(BASE_DIR / "run_app.py"),
            "--server.headless", "true",
            "--server.port", str(porta),
        ],
        cwd=str(BASE_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(60):
        if servidor_no_ar(porta, timeout=1.0):
            print("  Servidor no ar, com estado limpo.")
            return processo
        if processo.poll() is not None:
            print("  ERRO: o servidor encerrou sozinho. Rode 'python run_app.py' "
                  "para ver a mensagem.")
            return None
        time.sleep(1.0)

    print("  ERRO: o servidor nao respondeu a tempo.")
    processo.terminate()
    return None


def encerrar_arvore(processo: subprocess.Popen) -> None:
    """Encerra o processo E seus filhos.

    ``run_app.py`` e um lancador: ele roda o Streamlit como subprocesso. Matar
    so o lancador deixaria o servidor orfao segurando a porta, e a proxima
    gravacao falharia com "porta ja esta ocupada".
    """
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(processo.pid)],
            capture_output=True,
        )
    else:
        processo.terminate()
    try:
        processo.wait(timeout=15)
    except subprocess.TimeoutExpired:
        processo.kill()


# ======================================================================
# Roteiro
# ======================================================================
def gravar(url: str, visivel: bool, largura: int, altura: int) -> Path | None:
    from playwright.sync_api import TimeoutError as PWTimeout
    from playwright.sync_api import sync_playwright

    MEDIA_DIR.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as pw:
        navegador = pw.chromium.launch(headless=not visivel)
        contexto = navegador.new_context(
            viewport={"width": largura, "height": altura},
            record_video_dir=str(MEDIA_DIR),
            record_video_size={"width": largura, "height": altura},
            device_scale_factor=1,
        )
        pagina = contexto.new_page()
        pagina.set_default_timeout(30_000)

        def limpar_cena() -> None:
            """Tira do quadro o que nao pertence a demonstracao.

            A barra de ferramentas do Streamlit (Stop / Deploy / status) e util
            em desenvolvimento, mas polui um video de apresentacao.
            """
            pagina.add_style_tag(
                content="""
                [data-testid="stToolbar"],
                [data-testid="stStatusWidget"],
                [data-testid="stDecoration"] { display: none !important; }
                """
            )

        def neutro() -> None:
            """Afasta o cursor para nenhum tooltip ficar aberto no quadro."""
            pagina.mouse.move(largura - 40, altura - 40)
            pagina.wait_for_timeout(400)

        def frame(nome: str) -> None:
            """Guarda um quadro da cena.

            Serve para conferir o que foi gravado sem abrir o video, e rende
            imagens estaticas aproveitaveis no README.
            """
            pagina.screenshot(path=str(MEDIA_DIR / f"cena_{nome}.png"))

        try:
            # ---------- Cena 1: visao geral ----------
            print("  Cena 1/5  visao geral")
            pagina.goto(url, wait_until="domcontentloaded")
            # O Streamlit monta a arvore por websocket: espera o cabecalho existir.
            pagina.wait_for_selector("text=DECEPTION LOOP", timeout=45_000)
            limpar_cena()
            neutro()
            frame("1_visao_geral")
            pagina.wait_for_timeout(PAUSA)

            # Fecha o Design System Lab para revelar o painel de controle.
            lab = pagina.get_by_text(LAB, exact=False).first
            if lab.is_visible():
                lab.click()
                pagina.wait_for_timeout(PAUSA_CURTA)

            # ---------- Cena 2: ativacao ----------
            print("  Cena 2/5  ativando o monitoramento")
            ativar = pagina.get_by_role("button", name=BTN_ATIVAR)
            ativar.scroll_into_view_if_needed()
            pagina.wait_for_timeout(PAUSA_CURTA)
            ativar.click()
            # O LED passa a pulsar e o botao de simulacao sai do estado desabilitado.
            pagina.wait_for_selector("text=SISTEMA EM OPERACAO", timeout=30_000)
            pagina.wait_for_timeout(PAUSA)
            neutro()
            frame("2_monitoramento_ativo")

            # ---------- Cena 3: simulacao ao vivo ----------
            print("  Cena 3/5  simulando a invasao")
            simular = pagina.get_by_role("button", name=BTN_SIMULAR)
            simular.scroll_into_view_if_needed()
            pagina.wait_for_timeout(PAUSA_CURTA)
            simular.click()
            # A simulacao leva ~1s; o resultado aparece no painel de terminal.
            try:
                pagina.wait_for_selector("text=CICLO CONCLUIDO", timeout=30_000)
            except PWTimeout:
                print("    aviso: o texto de conclusao nao apareceu no tempo esperado")
            pagina.wait_for_timeout(PAUSA_LONGA)
            neutro()
            frame("3_simulacao")

            # ---------- Cena 4: navegacao pelas abas ----------
            print("  Cena 4/5  linha do tempo e protecoes geradas")
            pagina.get_by_role("tab", name=ABA_TIMELINE).click()
            neutro()
            pagina.wait_for_timeout(PAUSA_LONGA)
            frame("4a_linha_do_tempo")

            pagina.get_by_role("tab", name=ABA_PROTECOES).click()
            pagina.wait_for_timeout(PAUSA)
            # Desce um pouco para mostrar as regras listadas.
            pagina.mouse.wheel(0, 400)
            neutro()
            pagina.wait_for_timeout(PAUSA_LONGA)
            frame("4b_protecoes")

            # ---------- Cena 5: conclusao ----------
            print("  Cena 5/5  retorno ao painel principal")
            pagina.mouse.wheel(0, -400)
            pagina.wait_for_timeout(PAUSA_CURTA)
            pagina.get_by_role("tab", name=ABA_PAINEL).click()
            pagina.mouse.wheel(0, -2000)  # volta ao topo, mostrando o cabecalho
            neutro()
            pagina.wait_for_timeout(PAUSA_LONGA)
            frame("5_conclusao")

        except PWTimeout as exc:
            print(f"\n  ERRO: elemento nao encontrado a tempo.\n  {exc}")
            print("  Confira se os rotulos no topo deste script batem com app.py.")
        except Exception as exc:  # nao perder o video ja gravado
            print(f"\n  ERRO durante o roteiro: {exc}")

        # O arquivo so e finalizado quando o contexto fecha.
        caminho_video = pagina.video.path() if pagina.video else None
        contexto.close()
        navegador.close()

    if not caminho_video:
        return None

    origem = Path(caminho_video)
    if not origem.is_file():
        return None
    DESTINO.unlink(missing_ok=True)
    origem.replace(DESTINO)
    return DESTINO


# ======================================================================
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Grava um video do painel web do Deception Loop."
    )
    parser.add_argument(
        "--visivel", action="store_true",
        help="Mostra a janela do navegador durante a gravacao.",
    )
    parser.add_argument(
        "--fhd", action="store_true", help="Grava em 1920x1080 (padrao: 1280x720)."
    )
    parser.add_argument(
        "--porta", type=int, default=PORTA_PADRAO,
        help=f"Porta do servidor de gravacao (padrao: {PORTA_PADRAO}).",
    )
    parser.add_argument(
        "--reusar", action="store_true",
        help="Usa um servidor ja em execucao nesta porta em vez de subir um "
             "limpo. O video pode comecar de um estado sujo.",
    )
    args = parser.parse_args(argv)

    largura, altura = (1920, 1080) if args.fhd else (1280, 720)
    url = f"http://localhost:{args.porta}"

    print("=" * 66)
    print(" Deception Loop - gravacao do painel web")
    print("=" * 66)
    print(f" Resolucao: {largura}x{altura}")
    print(f" Servidor.: {url}")
    print(f" Destino..: {DESTINO}")
    print("=" * 66)

    processo = None
    if args.reusar and servidor_no_ar(args.porta):
        print("  Reutilizando o servidor ja em execucao (--reusar).")
    elif servidor_no_ar(args.porta):
        print(f"  ERRO: a porta {args.porta} ja esta ocupada.")
        print("  Use --porta OUTRA, ou --reusar para gravar com esse servidor.")
        return 1
    else:
        processo = subir_servidor(args.porta)
        if processo is None:
            return 1

    try:
        video = gravar(url, args.visivel, largura, altura)
    except KeyboardInterrupt:
        print("\n  Gravacao interrompida pelo usuario.")
        return 130
    finally:
        if processo is not None:
            print("  Encerrando o servidor que este script iniciou...")
            encerrar_arvore(processo)

    if video is None:
        print("\n  Nenhum video foi gerado.")
        return 1

    tamanho = video.stat().st_size / (1024 * 1024)
    print(f"\n  Video pronto: {video}")
    print(f"  Tamanho.....: {tamanho:.2f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())

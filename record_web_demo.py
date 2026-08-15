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
import shutil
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

# Amostragem do GIF: 500ms por quadro (2 fps). Mais que isso incha o arquivo
# sem ganho perceptivel, porque a interface muda em poucos momentos.
INTERVALO_GIF = 500
GIF_LARGURA = 800          # reduz o peso mantendo os textos legiveis
GIF_CORES = 128            # paleta adaptativa; a UI escura tolera bem
DESTINO_GIF = MEDIA_DIR / "demo_deception_loop.gif"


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
def gravar(
    url: str, visivel: bool, largura: int, altura: int, fazer_gif: bool = False
) -> tuple[Path | None, list[Path]]:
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

        quadros_gif: list[Path] | None = [] if fazer_gif else None
        pasta_quadros = MEDIA_DIR / "_quadros"
        if fazer_gif:
            shutil.rmtree(pasta_quadros, ignore_errors=True)
            pasta_quadros.mkdir(parents=True, exist_ok=True)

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

        def espera(ms: int) -> None:
            """Espera capturando quadros quando o modo GIF esta ligado.

            O .webm do Playwright nao renderiza inline no README do GitHub;
            um GIF renderiza em qualquer lugar. Em vez de converter o video
            (o que exigiria ffmpeg), amostramos a propria sessao.
            """
            if quadros_gif is None:
                pagina.wait_for_timeout(ms)
                return
            restante = ms
            while restante > 0:
                fatia = min(INTERVALO_GIF, restante)
                pagina.wait_for_timeout(fatia)
                restante -= fatia
                destino = pasta_quadros / f"q{len(quadros_gif):04d}.png"
                pagina.screenshot(path=str(destino))
                quadros_gif.append(destino)

        try:
            # ---------- Cena 1: visao geral ----------
            print("  Cena 1/5  visao geral")
            pagina.goto(url, wait_until="domcontentloaded")
            # O Streamlit monta a arvore por websocket: espera o cabecalho existir.
            pagina.wait_for_selector("text=DECEPTION LOOP", timeout=45_000)
            limpar_cena()
            neutro()
            frame("1_visao_geral")
            espera(PAUSA)

            # Fecha o Design System Lab para revelar o painel de controle.
            lab = pagina.get_by_text(LAB, exact=False).first
            if lab.is_visible():
                lab.click()
                espera(PAUSA_CURTA)

            # ---------- Cena 2: ativacao ----------
            print("  Cena 2/5  ativando o monitoramento")
            ativar = pagina.get_by_role("button", name=BTN_ATIVAR)
            ativar.scroll_into_view_if_needed()
            espera(PAUSA_CURTA)
            ativar.click()
            # O LED passa a pulsar e o botao de simulacao sai do estado desabilitado.
            pagina.wait_for_selector("text=SISTEMA EM OPERACAO", timeout=30_000)
            espera(PAUSA)
            neutro()
            frame("2_monitoramento_ativo")

            # ---------- Cena 3: simulacao ao vivo ----------
            print("  Cena 3/5  simulando a invasao")
            simular = pagina.get_by_role("button", name=BTN_SIMULAR)
            simular.scroll_into_view_if_needed()
            espera(PAUSA_CURTA)
            simular.click()
            # A simulacao leva ~1s; o resultado aparece no painel de terminal.
            try:
                pagina.wait_for_selector("text=CICLO CONCLUIDO", timeout=30_000)
            except PWTimeout:
                print("    aviso: o texto de conclusao nao apareceu no tempo esperado")
            espera(PAUSA_LONGA)
            neutro()
            frame("3_simulacao")

            # ---------- Cena 4: navegacao pelas abas ----------
            print("  Cena 4/5  linha do tempo e protecoes geradas")
            pagina.get_by_role("tab", name=ABA_TIMELINE).click()
            neutro()
            espera(PAUSA_LONGA)
            frame("4a_linha_do_tempo")

            pagina.get_by_role("tab", name=ABA_PROTECOES).click()
            espera(PAUSA)
            # Desce um pouco para mostrar as regras listadas.
            pagina.mouse.wheel(0, 400)
            neutro()
            espera(PAUSA_LONGA)
            frame("4b_protecoes")

            # ---------- Cena 5: conclusao ----------
            print("  Cena 5/5  retorno ao painel principal")
            pagina.mouse.wheel(0, -400)
            espera(PAUSA_CURTA)
            pagina.get_by_role("tab", name=ABA_PAINEL).click()
            pagina.mouse.wheel(0, -2000)  # volta ao topo, mostrando o cabecalho
            neutro()
            espera(PAUSA_LONGA)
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

    quadros = list(quadros_gif) if quadros_gif else []
    if not caminho_video:
        return None, quadros

    origem = Path(caminho_video)
    if not origem.is_file():
        return None, quadros
    DESTINO.unlink(missing_ok=True)
    origem.replace(DESTINO)
    return DESTINO, quadros


def montar_gif(quadros: list[Path]) -> Path | None:
    """Junta os quadros capturados num GIF animado otimizado.

    GIF em vez de video porque o README do GitHub renderiza GIF em qualquer
    lugar, enquanto ``<video>`` com caminho relativo nao toca.
    """
    if not quadros:
        print("  Nenhum quadro capturado; GIF nao gerado.")
        return None

    try:
        from PIL import Image
    except ImportError:
        print("  Pillow indisponivel; GIF nao gerado.")
        return None

    print(f"  Montando GIF a partir de {len(quadros)} quadros...")
    imagens = []
    for caminho in quadros:
        img = Image.open(caminho).convert("RGB")
        altura = round(img.height * GIF_LARGURA / img.width)
        img = img.resize((GIF_LARGURA, altura), Image.LANCZOS)
        # Paleta adaptativa por quadro rende cores melhores que a web-safe.
        imagens.append(img.quantize(colors=GIF_CORES, method=Image.MEDIANCUT))

    DESTINO_GIF.unlink(missing_ok=True)
    imagens[0].save(
        DESTINO_GIF,
        save_all=True,
        append_images=imagens[1:],
        duration=INTERVALO_GIF,
        loop=0,
        optimize=True,
        disposal=2,
    )
    shutil.rmtree(MEDIA_DIR / "_quadros", ignore_errors=True)
    return DESTINO_GIF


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
        "--gif", action="store_true",
        help="Alem do video, gera media/demo_deception_loop.gif para o README.",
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
        video, quadros = gravar(url, args.visivel, largura, altura, args.gif)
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

    if args.gif:
        gif = montar_gif(quadros)
        if gif is not None:
            mb = gif.stat().st_size / (1024 * 1024)
            print(f"  GIF pronto..: {gif}")
            print(f"  Tamanho.....: {mb:.2f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())

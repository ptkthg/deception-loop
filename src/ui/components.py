"""Componentes HTML do painel: icones SVG e blocos visuais reutilizaveis.

Cada funcao devolve uma string HTML pronta para ``st.markdown(..., unsafe_allow_html=True)``.
Os estilos ficam em :mod:`src.ui.styles`; aqui so mora a estrutura.
"""

from __future__ import annotations

from .styles import PALETA

# Paleta em uso. O CSS resolve as cores por variavel, mas os SVGs e os estilos
# inline sao montados em Python e precisam saber o tema ativo. O app chama
# set_paleta() a cada rerun, antes de renderizar.
_ATIVA: dict = dict(PALETA)


def set_paleta(nova: dict) -> None:
    """Define a paleta usada pelos componentes montados em Python."""
    _ATIVA.update({k: v for k, v in nova.items() if isinstance(v, str)})


def reset_paleta() -> None:
    """Volta a paleta padrao (util em testes)."""
    _ATIVA.clear()
    _ATIVA.update(PALETA)


def cor(nome: str) -> str:
    """Cor da paleta ativa, com queda para o padrao."""
    return _ATIVA.get(nome, PALETA.get(nome, "#FFFFFF"))

# ----------------------------------------------------------------------
# Icones (traco vetorial, 24x24, estilo linha fina)
# ----------------------------------------------------------------------
_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="{t}" height="{t}" '
    'viewBox="0 0 24 24" fill="none" stroke="{cor}" stroke-width="{w}" '
    'stroke-linecap="round" stroke-linejoin="round">{corpo}</svg>'
)

_CORPOS = {
    "escudo": '<path d="M12 2 4 5.5v6c0 5 3.4 9.3 8 10.5 4.6-1.2 8-5.5 8-10.5v-6L12 2Z"/>',
    "escudo_ok": (
        '<path d="M12 2 4 5.5v6c0 5 3.4 9.3 8 10.5 4.6-1.2 8-5.5 8-10.5v-6L12 2Z"/>'
        '<path d="m9 12 2 2 4-4"/>'
    ),
    "alerta": (
        '<path d="M12 2 4 5.5v6c0 5 3.4 9.3 8 10.5 4.6-1.2 8-5.5 8-10.5v-6L12 2Z"/>'
        '<path d="M12 8v4.5"/><circle cx="12" cy="16" r=".6" fill="currentColor"/>'
    ),
    "raio": '<path d="M13 2 4.5 13.5H11l-1 8.5 8.5-11.5H12l1-8.5Z"/>',
    "camadas": (
        '<path d="m12 2 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5"/>'
        '<path d="m3 17 9 5 9-5"/>'
    ),
    "alvo": (
        '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/>'
        '<path d="M12 1v3M12 20v3M1 12h3M20 12h3"/>'
    ),
    "lupa": '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/>',
    "cadeado": (
        '<rect x="4" y="10" width="16" height="11" rx="2"/>'
        '<path d="M8 10V7a4 4 0 0 1 8 0v3"/>'
    ),
    "impressao": (
        '<path d="M12 4a8 8 0 0 0-8 8v3"/><path d="M12 4a8 8 0 0 1 8 8v6"/>'
        '<path d="M8 12a4 4 0 0 1 8 0v6"/><path d="M12 12v8"/>'
    ),
    "barreira": (
        '<rect x="2" y="9" width="20" height="7" rx="1"/>'
        '<path d="M6 9V5M18 9v-4M6 16v4M18 16v4M10 9v7M14 9v7"/>'
    ),
    "relogio": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
    "isca": (
        '<path d="M4 7h16"/><path d="M6 7v11a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2V7"/>'
        '<path d="M9 7V5a3 3 0 0 1 6 0v2"/>'
    ),
}


def icone(nome: str, cor: str = "currentColor", tamanho: int = 18, largura: float = 1.8) -> str:
    """SVG inline de um dos icones do conjunto."""
    corpo = _CORPOS.get(nome, _CORPOS["escudo"])
    return _SVG.format(t=tamanho, cor=cor, w=largura, corpo=corpo)


# ----------------------------------------------------------------------
# Cabecalho
# ----------------------------------------------------------------------
def topbar(ativo: bool, em_alerta: bool) -> str:
    """Barra superior de marca com o LED de status em tempo real."""
    if em_alerta:
        classe, texto, marca = "dl-status alerta", "AMEACA DETECTADA", "&#9679;"
    elif ativo:
        classe, texto, marca = "dl-status on", "SISTEMA EM OPERACAO", "&#9679;"
    else:
        classe, texto, marca = "dl-status off", "SISTEMA PAUSADO", "&#9675;"

    cor_logo = cor("carmim") if em_alerta else cor("ciano")
    return f"""
    <div class="dl-topbar">
      <div class="dl-marca">
        <div class="dl-logo">{icone('escudo_ok', cor_logo, 22, 1.7)}</div>
        <div>
          <div class="dl-titulo">DECEPTION LOOP<span class="dl-tag">Enterprise SOAR v1.0</span></div>
          <p class="dl-subtitulo">
            Deteccao por engano com resposta automatizada &middot;
            da isca a regra de defesa em segundos
          </p>
        </div>
      </div>
      <div class="{classe}"><span class="dl-led"></span>{marca}&nbsp;{texto}</div>
    </div>
    """


# ----------------------------------------------------------------------
# Cards de metrica
# ----------------------------------------------------------------------
_MAPA_ACENTO = {
    "ciano": "ciano",
    "verde": "esmeralda",
    "vermelho": "carmim",
    "cinza": "texto_apagado",
}


def _acento(nome: str) -> tuple[str, str, str]:
    """(cor solida, preenchimento fraco, borda) para um acento nomeado.

    Os tons translucidos saem do proprio hex da paleta ativa, entao trocar de
    tema recolore tambem os fundos e bordas suaves.
    """
    chave = _MAPA_ACENTO.get(nome, "ciano")
    solida = cor(chave)
    return solida, f"{solida}22", f"{solida}4D"


def card_metrica(
    rotulo: str,
    valor: str,
    nota: str,
    acento: str = "ciano",
    nome_icone: str = "escudo",
    compacto: bool = False,
) -> str:
    """Card de metrica com borda de acento no topo e icone vetorial."""
    solida, fraco, borda = _acento(acento)
    classe_valor = "dl-card-valor compacto" if compacto else "dl-card-valor"
    return f"""
    <div class="dl-card" style="--dl-acento:{solida};--dl-acento-fraco:{fraco};
                                --dl-acento-borda:{borda};">
      <div class="dl-card-topo">
        <span class="dl-card-rotulo">{rotulo}</span>
        <span class="dl-card-icone">{icone(nome_icone, solida, 16, 1.9)}</span>
      </div>
      <div class="{classe_valor}">{valor}</div>
      <div class="dl-card-nota">{nota}</div>
    </div>
    """


# ----------------------------------------------------------------------
# Stepper
# ----------------------------------------------------------------------
PASSOS = (
    ("01", "Deteccao (Isca)", "Alguem tocou no arquivo-armadilha", "isca"),
    ("02", "Analise em Tempo Real", "O conteudo e identificado unicamente", "lupa"),
    ("03", "Imunizacao Automatica", "Defesas geradas e salvas em disco", "cadeado"),
)


def stepper(etapa: int) -> str:
    """Fluxo horizontal de 3 passos com conectores.

    ``etapa`` = quantos passos ja foram concluidos (0 a 3). O passo de indice
    ``etapa`` fica marcado como o atual.
    """
    blocos: list[str] = []
    for i, (num, titulo, desc, ic) in enumerate(PASSOS):
        if etapa > i:
            classe = "dl-passo feito"
            conteudo = icone(ic, cor("esmeralda"), 18, 1.9)
        elif etapa == i:
            classe = "dl-passo atual"
            conteudo = icone(ic, cor("ciano"), 18, 1.9)
        else:
            classe, conteudo = "dl-passo", num

        blocos.append(
            f'<div class="{classe}">'
            f'<div class="dl-passo-bolha">{conteudo}</div>'
            f'<div class="dl-passo-titulo">{num}. {titulo}</div>'
            f'<div class="dl-passo-desc">{desc}</div>'
            f"</div>"
        )
        if i < len(PASSOS) - 1:
            ativo = " ativo" if etapa > i else ""
            blocos.append(f'<div class="dl-conector{ativo}"></div>')

    return f'<div class="dl-stepper">{"".join(blocos)}</div>'


def timeline_vertical(etapa: int) -> str:
    """Mesmos passos do :func:`stepper`, dispostos como linha do tempo vertical.

    Os textos sao identicos aos da versao horizontal de proposito: trocar de
    layout muda a forma, nunca o conteudo.
    """
    itens: list[str] = []
    for i, (num, titulo, desc, ic) in enumerate(PASSOS):
        if etapa > i:
            classe = "dl-tl-item feito"
            bolha = icone(ic, cor("esmeralda"), 18, 1.9)
        elif etapa == i:
            classe = "dl-tl-item atual"
            bolha = icone(ic, cor("ciano"), 18, 1.9)
        else:
            classe, bolha = "dl-tl-item", num

        itens.append(
            f'<div class="{classe}">'
            f'<div class="dl-tl-bolha">{bolha}</div>'
            f'<div class="dl-tl-corpo">'
            f'<div class="dl-tl-titulo">{num}. {titulo}</div>'
            f'<div class="dl-tl-desc">{desc}</div>'
            f"</div></div>"
        )

    return f'<div class="dl-timeline">{"".join(itens)}</div>'


def grid_compacto(etapa: int) -> str:
    """Mesmos passos, em grade 3x1 com o icone destacado no topo de cada card."""
    cards: list[str] = []
    for i, (num, titulo, desc, ic) in enumerate(PASSOS):
        if etapa > i:
            classe, cor_ic = "dl-grid-card feito", cor("esmeralda")
        elif etapa == i:
            classe, cor_ic = "dl-grid-card atual", cor("ciano")
        else:
            classe, cor_ic = "dl-grid-card", cor("texto_apagado")

        cards.append(
            f'<div class="{classe}">'
            f'<div class="dl-grid-icone">{icone(ic, cor_ic, 24, 1.7)}</div>'
            f'<div class="dl-grid-num">PASSO {num}</div>'
            f'<div class="dl-grid-titulo">{titulo}</div>'
            f'<div class="dl-grid-desc">{desc}</div>'
            f"</div>"
        )

    return f'<div class="dl-grid">{"".join(cards)}</div>'


def fluxo(etapa: int, layout: str) -> str:
    """Renderiza o passo a passo no layout escolhido no Design System Lab.

    Os tres layouts usam as mesmas constantes de :data:`PASSOS`: trocar de
    layout muda a forma, nunca o conteudo.
    """
    if layout == "Vertical Timeline":
        return timeline_vertical(etapa)
    if layout == "Grid Compacto de Cards":
        return grid_compacto(etapa)
    return stepper(etapa)


# ----------------------------------------------------------------------
# Terminal
# ----------------------------------------------------------------------
def terminal(titulo: str, linhas: list[tuple[str, str, str, str]], cursor: bool = False) -> str:
    """Painel estilo terminal.

    Cada linha e ``(hora, origem, mensagem, nivel)``; nivel em
    ``""``, ``"ok"``, ``"erro"`` ou ``"aviso"``.
    """
    corpo = []
    for hora, origem, mensagem, nivel in linhas:
        classe = f"dl-term-msg {nivel}".strip()
        corpo.append(
            f'<div class="dl-term-linha">'
            f'<span class="dl-term-hora">{hora}</span>'
            f'<span class="dl-term-tag">{origem}</span>'
            f'<span class="{classe}">{mensagem}</span>'
            f"</div>"
        )
    if cursor:
        corpo.append('<div class="dl-term-linha"><span class="dl-cursor"></span></div>')

    return f"""
    <div class="dl-term">
      <div class="dl-term-barra">
        <span class="dl-term-ponto" style="background:{cor('carmim')}"></span>
        <span class="dl-term-ponto" style="background:{cor('ambar')}"></span>
        <span class="dl-term-ponto" style="background:{cor('esmeralda')}"></span>
        <span class="dl-term-titulo">{titulo}</span>
      </div>
      <div class="dl-term-corpo">{"".join(corpo)}</div>
    </div>
    """


# ----------------------------------------------------------------------
# Barra lateral
# ----------------------------------------------------------------------
def secao(titulo: str) -> str:
    """Titulo de secao da barra lateral, com filete degrade."""
    return f'<div class="dl-sec">{titulo}</div>'


def caixa_monitor(ativo: bool) -> str:
    """Bloco de status do monitoramento na barra lateral."""
    if ativo:
        return f"""
        <div class="dl-monitor on">
          <div class="dl-monitor-linha">
            <span class="dl-led" style="background:{cor('esmeralda')};
                  animation:dl-pulse 1.85s ease-in-out infinite;"></span>
            <span class="dl-monitor-rotulo">Protecao ativa</span>
          </div>
          <div class="dl-monitor-nota">A pasta da isca esta sob vigilancia continua.</div>
        </div>
        """
    return """
    <div class="dl-monitor">
      <div class="dl-monitor-linha">
        <span class="dl-led"></span>
        <span class="dl-monitor-rotulo">Protecao inativa</span>
      </div>
      <div class="dl-monitor-nota">Nenhuma pasta esta sendo vigiada no momento.</div>
    </div>
    """

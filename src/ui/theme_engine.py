"""Motor de temas do Design System Lab.

O CSS base (:mod:`src.ui.styles`) define a estrutura e os valores padrao em
CSS variables. Este modulo produz um bloco que **sobrescreve** essas variaveis
conforme as escolhas do usuario, mais os trechos de tipografia, superficie de
card e estilo de botao. Nada de estrutura e reescrito, so os tokens.

Fluxo de uso::

    cfg = resolver_config(preset="Matrix / Terminal (Cyberpunk)")
    st.markdown(f"<style>{css_dinamico(cfg)}</style>", unsafe_allow_html=True)
    ui.set_paleta(cfg["tokens"])
"""

from __future__ import annotations

from typing import Any

# ======================================================================
# A. Fundos (familias de superficie)
# ======================================================================
FUNDOS: dict[str, dict[str, Any]] = {
    "Fundo Escuro Profundo": {
        "escuro": True,
        "fundo": "#0B0F17",
        "fundo_alt": "#0F172A",
        "card": "#1E293B",
        "borda": "#334155",
        "texto": "#E2E8F0",
        "texto_fraco": "#94A3B8",
        "texto_apagado": "#64748B",
        "codigo": "#070B12",
        "esmeralda": "#10B981",
        "carmim": "#EF4444",
        "ambar": "#F59E0B",
        "neu_esc": "rgba(0,0,0,.55)",
        "neu_clara": "rgba(255,255,255,.04)",
    },
    "Fundo Claro Empresarial": {
        "escuro": False,
        "fundo": "#FAFAFA",
        "fundo_alt": "#FFFFFF",
        "card": "#FFFFFF",
        "borda": "#E5E7EB",
        "texto": "#0A0A0A",
        "texto_fraco": "#525252",
        "texto_apagado": "#8A8A8A",
        "codigo": "#F5F5F5",
        "esmeralda": "#15803D",
        "carmim": "#DC2626",
        "ambar": "#B45309",
        "neu_esc": "rgba(148,163,184,.40)",
        "neu_clara": "rgba(255,255,255,.95)",
    },
    "Fundo Cyber Neon": {
        "escuro": True,
        "fundo": "#050505",
        "fundo_alt": "#0A0F0A",
        "card": "#0A140C",
        "borda": "#16401F",
        "texto": "#C9FFD9",
        "texto_fraco": "#5FD37A",
        "texto_apagado": "#2F8A45",
        "codigo": "#000000",
        "esmeralda": "#00FF66",
        "carmim": "#FF2E5B",
        "ambar": "#CCFF00",
        "neu_esc": "rgba(0,0,0,.9)",
        "neu_clara": "rgba(0,255,102,.07)",
    },
}
FUNDO_PADRAO = "Fundo Escuro Profundo"


# ======================================================================
# A2. Cores de destaque
# ======================================================================
ACENTOS: dict[str, str] = {
    "Ciano Ciber": "#06B6D4",
    "Verde Esmeralda": "#10B981",
    "Roxo Tech": "#8B5CF6",
    "Amarelo Alerta": "#F59E0B",
}
ACENTO_PADRAO = "Ciano Ciber"


# ======================================================================
# B. Tipografia
# ======================================================================
FONTES: dict[str, dict[str, str]] = {
    "Moderna / Tech": {
        "import": (
            "@import url('https://fonts.googleapis.com/css2?"
            "family=Inter:wght@400;500;600;700;800&"
            "family=JetBrains+Mono:wght@400;500;700&display=swap');"
        ),
        "texto": "'Inter', -apple-system, 'Segoe UI', system-ui, sans-serif",
        "mono": "'JetBrains Mono', 'Cascadia Code', 'Consolas', monospace",
        "escala": "1",
    },
    "Geometrica": {
        "import": (
            "@import url('https://fonts.googleapis.com/css2?"
            "family=Poppins:wght@400;500;600;700;800&"
            "family=Space+Mono:wght@400;700&display=swap');"
        ),
        "texto": "'Poppins', 'Segoe UI', system-ui, sans-serif",
        "mono": "'Space Mono', 'Consolas', monospace",
        "escala": ".98",
    },
    "Minimalista": {
        "import": (
            "@import url('https://fonts.googleapis.com/css2?"
            "family=Montserrat:wght@400;500;600;700;800&"
            "family=Fira+Code:wght@400;500;600;700&display=swap');"
        ),
        "texto": "'Montserrat', 'Segoe UI', system-ui, sans-serif",
        "mono": "'Fira Code', 'Cascadia Code', 'Consolas', monospace",
        "escala": "1",
    },
}
FONTE_PADRAO = "Moderna / Tech"


# ======================================================================
# C / D / E. Superficies, layouts e botoes
# ======================================================================
ESTILOS_CARD = ("Glassmorphism", "Flat Minimal", "Neon Glow", "Neumorphism")
CARD_PADRAO = "Glassmorphism"

LAYOUTS = (
    "Stepper Horizontal Conectado",
    "Vertical Timeline",
    "Grid Compacto de Cards",
)
LAYOUT_PADRAO = "Stepper Horizontal Conectado"

ESTILOS_BOTAO = ("CTA Neon", "Outline Minimalista", "Console/Terminal")
BOTAO_PADRAO = "CTA Neon"


# ======================================================================
# Presets completos
# ======================================================================
PRESET_CUSTOMIZADO = "Customizado (Controle Manual)"

PRESETS: dict[str, dict[str, Any] | None] = {
    "CrowdStrike Falcon (SOC Dark)": {
        "fundo": "Fundo Escuro Profundo",
        "accent": "Ciano Ciber",
        "fonte": "Moderna / Tech",
        "card": "Glassmorphism",
        "layout": "Stepper Horizontal Conectado",
        "botao": "CTA Neon",
    },
    "Vercel / Next.js (Minimalist Light)": {
        "fundo": "Fundo Claro Empresarial",
        "accent": "Ciano Ciber",
        "fonte": "Moderna / Tech",
        "card": "Flat Minimal",
        "layout": "Grid Compacto de Cards",
        "botao": "Console/Terminal",
        # O acento da Vercel e o proprio preto: botao solido, borda fina.
        "override": {"accent": "#0A0A0A", "borda": "#EAEAEA", "texto_fraco": "#666666"},
    },
    "Matrix / Terminal (Cyberpunk)": {
        "fundo": "Fundo Cyber Neon",
        "accent": "Verde Esmeralda",
        "fonte": "Minimalista",
        "card": "Neon Glow",
        "layout": "Vertical Timeline",
        "botao": "Console/Terminal",
        "texto_mono": True,  # Fira Code tambem no corpo do texto
        "override": {"accent": "#00FF66", "esmeralda": "#00FF66"},
    },
    "Datadog / Cloudflare (Midnight Navy)": {
        "fundo": "Fundo Escuro Profundo",
        "accent": "Roxo Tech",
        "fonte": "Moderna / Tech",
        "card": "Glassmorphism",
        "layout": "Stepper Horizontal Conectado",
        "botao": "CTA Neon",
        "override": {
            "fundo": "#0D1117",
            "fundo_alt": "#131A24",
            "card": "#161B22",
            "borda": "#30363D",
            "texto": "#E6EDF3",
            "texto_fraco": "#9BA7B4",
            "texto_apagado": "#6E7A8A",
            "codigo": "#010409",
            "accent": "#8B5CF6",
            "esmeralda": "#3FB950",
            "carmim": "#F85149",
        },
    },
    PRESET_CUSTOMIZADO: None,
}
PRESET_PADRAO = "CrowdStrike Falcon (SOC Dark)"


# ======================================================================
# Resolucao da configuracao
# ======================================================================
def resolver_config(
    preset: str = PRESET_PADRAO,
    fundo: str = FUNDO_PADRAO,
    accent: str = ACENTO_PADRAO,
    fonte: str = FONTE_PADRAO,
    card: str = CARD_PADRAO,
    layout: str = LAYOUT_PADRAO,
    botao: str = BOTAO_PADRAO,
) -> dict[str, Any]:
    """Junta preset e escolhas manuais numa configuracao unica e completa.

    Um preset conhecido manda em tudo; ``Customizado`` usa os seletores
    granulares. O resultado sempre carrega a paleta final ja resolvida em
    ``tokens``, pronta para o CSS e para os componentes Python.
    """
    base = PRESETS.get(preset)
    if base is not None:
        escolha = {
            "fundo": base["fundo"],
            "accent": base["accent"],
            "fonte": base["fonte"],
            "card": base["card"],
            "layout": base["layout"],
            "botao": base["botao"],
            "texto_mono": bool(base.get("texto_mono")),
            "override": dict(base.get("override", {})),
        }
    else:
        escolha = {
            "fundo": fundo,
            "accent": accent,
            "fonte": fonte,
            "card": card,
            "layout": layout,
            "botao": botao,
            "texto_mono": False,
            "override": {},
        }

    paleta = dict(FUNDOS.get(escolha["fundo"], FUNDOS[FUNDO_PADRAO]))
    paleta["accent"] = ACENTOS.get(escolha["accent"], ACENTOS[ACENTO_PADRAO])
    paleta.update(escolha["override"])

    # "ciano" e o nome historico do acento primario dentro dos componentes.
    paleta["ciano"] = paleta["accent"]
    paleta["indigo"] = paleta.get("indigo", paleta["accent"])
    paleta["brilho"] = _rgba(paleta["accent"], 0.16)

    escolha["preset"] = preset
    escolha["tokens"] = paleta
    return escolha


def _rgba(hexa: str, alfa: float) -> str:
    """Converte ``#RRGGBB`` em ``rgba(...)`` com a opacidade pedida."""
    h = hexa.lstrip("#")
    if len(h) != 6:
        return f"rgba(6,182,212,{alfa})"
    r, g, b = (int(h[i : i + 2], 16) for i in (0, 2, 4))
    return f"rgba({r},{g},{b},{alfa})"


def tokens(preset_ou_config: Any = PRESET_PADRAO) -> dict:
    """Paleta final de uma configuracao (ou do preset informado)."""
    if isinstance(preset_ou_config, dict):
        return preset_ou_config.get("tokens", {})
    return resolver_config(preset=preset_ou_config)["tokens"]


# ======================================================================
# Geradores de CSS
# ======================================================================
def _superficies(estilo: str, p: dict) -> str:
    """CSS das superficies (cards, stepper, topbar, terminal) por estilo."""
    if estilo == "Flat Minimal":
        return """
.dl-card, .dl-stepper, .dl-timeline, .dl-grid-card, .dl-topbar, .dl-monitor, .dl-term {
  backdrop-filter: none !important; -webkit-backdrop-filter: none !important;
  background: var(--dl-card) !important;
  box-shadow: none !important;
  border: 1px solid var(--dl-borda) !important;
  border-radius: 8px !important;
}
.dl-term { background: var(--dl-codigo) !important; }
.dl-card:hover, .dl-grid-card:hover {
  transform: none !important; box-shadow: none !important;
  border-color: var(--dl-acento, var(--dl-ciano)) !important;
}
.dl-topbar::before { opacity: 0; }
"""
    if estilo == "Neon Glow":
        brilho_forte = _rgba(p["accent"], 0.55)
        brilho_medio = _rgba(p["accent"], 0.28)
        return f"""
.dl-card, .dl-stepper, .dl-timeline, .dl-grid-card, .dl-topbar, .dl-monitor {{
  backdrop-filter: none !important; -webkit-backdrop-filter: none !important;
  background: var(--dl-card) !important;
  border: 1px solid var(--dl-acento, var(--dl-ciano)) !important;
  border-radius: 10px !important;
  box-shadow: 0 0 14px {brilho_medio}, inset 0 0 22px rgba(0,0,0,.5) !important;
}}
.dl-card {{ animation: dl-neon 2.6s ease-in-out infinite; }}
@keyframes dl-neon {{
  0%,100% {{ box-shadow: 0 0 12px {brilho_medio}, inset 0 0 22px rgba(0,0,0,.5); }}
  50%     {{ box-shadow: 0 0 26px {brilho_forte}, inset 0 0 22px rgba(0,0,0,.5); }}
}}
.dl-card:hover, .dl-grid-card:hover {{
  transform: translateY(-3px) !important;
  box-shadow: 0 0 34px {brilho_forte} !important;
}}
.dl-card-valor, .dl-titulo {{ text-shadow: 0 0 12px {brilho_medio}; }}
.dl-term {{
  border: 1px solid var(--dl-acento, var(--dl-ciano)) !important;
  box-shadow: 0 0 16px {brilho_medio} !important;
}}
@media (prefers-reduced-motion: reduce) {{
  .dl-card {{ animation: none !important; }}
}}
"""
    if estilo == "Neumorphism":
        return """
.dl-card, .dl-stepper, .dl-timeline, .dl-grid-card, .dl-topbar, .dl-monitor {
  backdrop-filter: none !important; -webkit-backdrop-filter: none !important;
  background: var(--dl-card) !important;
  border: none !important;
  border-radius: 18px !important;
  box-shadow: 7px 7px 16px var(--dl-neu-esc),
              -7px -7px 16px var(--dl-neu-clara) !important;
}
.dl-card:hover, .dl-grid-card:hover {
  transform: translateY(-2px) !important;
  box-shadow: 10px 10px 22px var(--dl-neu-esc),
              -10px -10px 22px var(--dl-neu-clara) !important;
}
.dl-card::before, .dl-grid-card::before {
  height: 4px !important; left: 18px !important; right: 18px !important;
  border-radius: 0 0 4px 4px !important;
}
.dl-passo-bolha, .dl-tl-bolha, .dl-grid-icone {
  border: none !important;
  box-shadow: inset 3px 3px 7px var(--dl-neu-esc),
              inset -3px -3px 7px var(--dl-neu-clara) !important;
}
.dl-term {
  border: none !important; border-radius: 18px !important;
  box-shadow: inset 4px 4px 10px var(--dl-neu-esc),
              inset -4px -4px 10px var(--dl-neu-clara) !important;
}
"""
    # Glassmorphism: reforca o padrao definido no CSS base.
    return """
.dl-card, .dl-stepper, .dl-timeline, .dl-grid-card, .dl-topbar {
  backdrop-filter: blur(10px) !important; -webkit-backdrop-filter: blur(10px) !important;
  border-radius: 12px !important;
}
.dl-card:hover, .dl-grid-card:hover {
  transform: translateY(-3px) !important;
  box-shadow: 0 14px 34px rgba(0,0,0,.46), 0 0 26px var(--dl-brilho) !important;
}
"""


def _botoes(estilo: str, p: dict) -> str:
    """CSS do CTA principal (botao Simular Invasao) por estilo."""
    accent = p["accent"]
    texto_no_accent = "#FFFFFF" if _escuro(accent) else "#04121A"

    if estilo == "Outline Minimalista":
        return f"""
[data-testid="stMain"] .stButton > button[kind="primary"],
[data-testid="stMain"] [data-testid="stBaseButton-primary"] {{
  background: transparent !important;
  border: 1.5px solid {accent} !important;
  color: {accent} !important;
  box-shadow: none !important;
  text-transform: none !important; letter-spacing: .04em !important;
  font-weight: 600 !important;
}}
[data-testid="stMain"] .stButton > button[kind="primary"]:hover:not(:disabled),
[data-testid="stMain"] [data-testid="stBaseButton-primary"]:hover:not(:disabled) {{
  background: {_rgba(accent, .12)} !important;
  transform: none !important; filter: none !important;
}}
"""
    if estilo == "Console/Terminal":
        return f"""
[data-testid="stMain"] .stButton > button[kind="primary"],
[data-testid="stMain"] [data-testid="stBaseButton-primary"] {{
  background: {accent} !important;
  border: none !important;
  border-radius: 4px !important;
  color: {texto_no_accent} !important;
  font-family: var(--dl-mono) !important;
  font-weight: 700 !important; letter-spacing: .12em !important;
  text-transform: uppercase !important;
  box-shadow: none !important;
}}
[data-testid="stMain"] .stButton > button[kind="primary"]:hover:not(:disabled),
[data-testid="stMain"] [data-testid="stBaseButton-primary"]:hover:not(:disabled) {{
  filter: brightness(1.15) !important; transform: none !important;
}}
"""
    # CTA Neon
    return f"""
[data-testid="stMain"] .stButton > button[kind="primary"],
[data-testid="stMain"] [data-testid="stBaseButton-primary"] {{
  background: linear-gradient(100deg, {accent} 0%, {p.get('esmeralda', accent)} 120%) !important;
  border: none !important;
  color: {texto_no_accent} !important;
  font-weight: 800 !important; letter-spacing: .1em !important;
  text-transform: uppercase !important;
  box-shadow: 0 8px 24px {_rgba(accent, .32)} !important;
}}
[data-testid="stMain"] .stButton > button[kind="primary"]:hover:not(:disabled),
[data-testid="stMain"] [data-testid="stBaseButton-primary"]:hover:not(:disabled) {{
  box-shadow: 0 12px 38px {_rgba(accent, .55)} !important;
  transform: translateY(-2px) !important; filter: brightness(1.08) !important;
}}
"""


def _escuro(hexa: str) -> bool:
    """True se a cor for escura o bastante para pedir texto claro por cima."""
    h = hexa.lstrip("#")
    if len(h) != 6:
        return False
    r, g, b = (int(h[i : i + 2], 16) for i in (0, 2, 4))
    return (0.299 * r + 0.587 * g + 0.114 * b) < 140


def _ajustes_tema_claro(p: dict) -> str:
    """Correcoes necessarias quando o fundo e claro.

    O CSS base assume superficies escuras: varias camadas usam rgba escuro e
    o Streamlit pinta o proprio fundo. Sem estes ajustes, o tema claro fica
    com texto claro sobre fundo claro em alguns pontos.
    """
    if p["escuro"]:
        return ""
    return f"""
[data-testid="stAppViewContainer"] > .main {{
  background: radial-gradient(1100px 460px at 12% -12%, {p['brilho']}, transparent 62%);
}}
.dl-topbar {{
  background: linear-gradient(135deg, #FFFFFF 0%, {p['fundo_alt']} 100%) !important;
  box-shadow: 0 4px 16px rgba(15,23,42,.07) !important;
}}
.dl-titulo, h1, h2, h3, h4 {{ color: {p['texto']} !important; }}
.dl-card, .dl-stepper, .dl-timeline, .dl-grid-card {{ background: {p['card']} !important; }}
.dl-status, .dl-monitor, .dl-passo-bolha, .dl-tl-bolha, .dl-grid-icone {{
  background: {p['fundo_alt']} !important;
}}
.dl-term {{ background: {p['codigo']} !important; }}
.dl-term-barra {{ background: {p['fundo']} !important; }}
.dl-term-msg {{ color: {p['texto']} !important; }}
.dl-term-hora {{ color: {p['texto_apagado']} !important; }}
[data-testid="stCode"], pre, [data-testid="stCode"] code {{ color: {p['texto']} !important; }}
[data-testid="stMetric"] {{ background: {p['fundo_alt']} !important; }}
[data-testid="stMetricValue"] {{ color: {p['texto']} !important; }}
[data-testid="stExpander"], [data-testid="stAlert"] {{ background: {p['fundo_alt']} !important; }}
[data-testid="stSidebar"] {{ background: {p['fundo_alt']} !important; }}
[data-testid="stMain"] .stButton > button {{
  background: {p['fundo_alt']} !important; color: {p['texto']} !important;
}}
"""


def _texto_monoespacado(f: dict) -> str:
    """Aplica a fonte mono ao corpo inteiro (visual de terminal)."""
    return f"""
html, body, [data-testid="stAppViewContainer"],
[data-testid="stMain"] p, [data-testid="stMain"] li,
[data-testid="stMain"] label,
[data-testid="stMain"] span:not([data-testid="stIconMaterial"]),
h1, h2, h3, h4 {{
  font-family: {f['mono']} !important;
}}
/* A barra lateral sem o :not() geral: aqui tambem os icones ficam de fora. */
[data-testid="stSidebar"] p, [data-testid="stSidebar"] li,
[data-testid="stSidebar"] label,
[data-testid="stSidebar"] span:not([data-testid="stIconMaterial"]) {{
  font-family: {f['mono']} !important;
}}
[data-testid="stIconMaterial"] {{
  font-family: 'Material Symbols Rounded' !important;
}}
"""


def css_dinamico(config: dict[str, Any]) -> str:
    """CSS de tema, para ser envolvido em ``<style>`` pelo chamador."""
    p = config["tokens"]
    f = FONTES.get(config["fonte"], FONTES[FONTE_PADRAO])

    variaveis = f"""
{f['import']}
:root {{
  --dl-fundo:       {p['fundo']};
  --dl-fundo-alt:   {p['fundo_alt']};
  --dl-card:        {p['card']};
  --dl-borda:       {p['borda']};
  --dl-texto:       {p['texto']};
  --dl-texto-fraco: {p['texto_fraco']};
  --dl-apagado:     {p['texto_apagado']};
  --dl-ciano:       {p['accent']};
  --dl-esmeralda:   {p['esmeralda']};
  --dl-carmim:      {p['carmim']};
  --dl-codigo:      {p['codigo']};
  --dl-neu-esc:     {p['neu_esc']};
  --dl-neu-clara:   {p['neu_clara']};
  --dl-brilho:      {p['brilho']};
  --dl-fonte:       {f['texto']};
  --dl-mono:        {f['mono']};
}}
html, body, [data-testid="stAppViewContainer"], [data-testid="stApp"] {{
  background: {p['fundo']};
  color: {p['texto']};
  font-family: {f['texto']};
  font-size: calc(1rem * {f['escala']});
}}
/* O :not() e obrigatorio: os icones do Streamlit sao <span> que desenham
   ligaduras da fonte Material Symbols. Trocar a familia deles faz o nome do
   icone ("keyboard_arrow_down") vazar como texto por cima do rotulo. */
[data-testid="stMain"] p, [data-testid="stMain"] li,
[data-testid="stMain"] label,
[data-testid="stMain"] span:not([data-testid="stIconMaterial"]) {{
  font-family: {f['texto']};
}}
code, kbd, pre, [data-testid="stCode"] code {{ font-family: {f['mono']} !important; }}
"""
    partes = [
        variaveis,
        _superficies(config["card"], p),
        _botoes(config["botao"], p),
        _ajustes_tema_claro(p),
    ]
    if config.get("texto_mono"):
        partes.append(_texto_monoespacado(f))
    return "\n".join(partes)

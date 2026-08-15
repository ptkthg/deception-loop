"""Tema visual do painel: paleta SOC dark e CSS customizado.

Separado de ``app.py`` para que a folha de estilo possa evoluir sem tocar na
logica da aplicacao. A funcao publica e :func:`css_completo`, cujo retorno e
injetado uma unica vez por sessao via ``st.markdown(..., unsafe_allow_html=True)``.

Os seletores usam ``data-testid`` sempre que possivel: as classes CSS geradas
pelo Streamlit sao ofuscadas e mudam entre versoes, enquanto os testids sao
parte da API de teste e mudam muito menos.
"""

from __future__ import annotations

# ----------------------------------------------------------------------
# Paleta SOC dark. Exposta em Python para uso nos componentes HTML.
# ----------------------------------------------------------------------
PALETA = {
    # Superficies
    "fundo": "#0B0F17",
    "fundo_alt": "#0F172A",
    "card": "#1E293B",
    "card_topo": "#233246",
    "borda": "#334155",
    "borda_suave": "#1E293B",
    # Texto
    "texto": "#E2E8F0",
    "texto_fraco": "#94A3B8",
    "texto_apagado": "#64748B",
    # Acentos
    "ciano": "#06B6D4",
    "esmeralda": "#10B981",
    "carmim": "#EF4444",
    "ambar": "#F59E0B",
    "indigo": "#6366F1",
}

# Nomes curtos usados pelo app.py.
VERDE = PALETA["esmeralda"]
VERMELHO = PALETA["carmim"]
AZUL = PALETA["ciano"]
CINZA = PALETA["texto_apagado"]
TEXTO = PALETA["texto"]
TEXTO_FRACO = PALETA["texto_fraco"]
CARD = PALETA["card"]
BORDA = PALETA["borda"]

FONTE_TEXTO = "'Inter', -apple-system, 'Segoe UI', system-ui, sans-serif"
FONTE_MONO = "'JetBrains Mono', 'Cascadia Code', 'Consolas', monospace"


# ----------------------------------------------------------------------
# Folha de estilo
# ----------------------------------------------------------------------
_FONTES = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;700&display=swap');
"""

_BASE = """
:root {
  --dl-fundo:        #0B0F17;
  --dl-fundo-alt:    #0F172A;
  --dl-card:         #1E293B;
  --dl-borda:        #334155;
  --dl-texto:        #E2E8F0;
  --dl-texto-fraco:  #94A3B8;
  --dl-apagado:      #64748B;
  --dl-ciano:        #06B6D4;
  --dl-esmeralda:    #10B981;
  --dl-carmim:       #EF4444;
  --dl-codigo:       #070B12;
  --dl-fonte:        'Inter', -apple-system, 'Segoe UI', system-ui, sans-serif;
  --dl-mono:         'JetBrains Mono', 'Cascadia Code', 'Consolas', monospace;
  /* Sombras do estilo Neumorphism, trocadas pelo motor de temas. */
  --dl-neu-esc:      rgba(0,0,0,.55);
  --dl-neu-clara:    rgba(255,255,255,.04);
}

html, body, [data-testid="stAppViewContainer"], [data-testid="stApp"] {
  background: var(--dl-fundo);
  color: var(--dl-texto);
  font-family: var(--dl-fonte);
  -webkit-font-smoothing: antialiased;
}

/* Brilho ambiente sutil no topo, comum em consoles de SOC. */
[data-testid="stAppViewContainer"] > .main {
  background:
    radial-gradient(1100px 460px at 12% -12%, rgba(6,182,212,.10), transparent 62%),
    radial-gradient(900px 420px at 92% -18%, rgba(99,102,241,.09), transparent 60%);
}

[data-testid="stHeader"] { background: transparent; }
[data-testid="stToolbar"] { right: 1rem; }
#MainMenu, footer { visibility: hidden; }

[data-testid="stMain"] .block-container {
  padding-top: 1.6rem;
  padding-bottom: 3rem;
  max-width: 1500px;
}

h1, h2, h3, h4 {
  font-family: var(--dl-fonte);
  color: var(--dl-texto);
  letter-spacing: -.02em;
  font-weight: 700;
}
h2 { font-size: 1.22rem !important; }
h3 { font-size: 1.04rem !important; }
p, span, label, li { color: var(--dl-texto); }
small, .stCaption, [data-testid="stCaptionContainer"] { color: var(--dl-apagado) !important; }
code, kbd, pre { font-family: var(--dl-mono) !important; }
hr { border-color: var(--dl-borda); opacity: .55; }
"""

_HEADER = """
/* ---------- Cabecalho de marca ---------- */
.dl-topbar {
  display: flex; align-items: center; justify-content: space-between;
  gap: 1.2rem; flex-wrap: wrap;
  padding: 1.05rem 1.5rem;
  margin-bottom: 1.5rem;
  border: 1px solid var(--dl-borda);
  border-radius: 14px;
  background:
    linear-gradient(135deg, rgba(30,41,59,.92) 0%, rgba(15,23,42,.92) 100%);
  box-shadow: 0 10px 34px rgba(0,0,0,.42), inset 0 1px 0 rgba(255,255,255,.05);
  position: relative; overflow: hidden;
}
/* Fio de luz no topo, do ciano ao esmeralda. */
.dl-topbar::before {
  content: ""; position: absolute; inset: 0 0 auto 0; height: 2px;
  background: linear-gradient(90deg,
    transparent, var(--dl-ciano) 22%, var(--dl-esmeralda) 62%, transparent);
  opacity: .85;
}
.dl-marca { display: flex; align-items: center; gap: .95rem; }
.dl-logo {
  width: 42px; height: 42px; flex: none;
  display: grid; place-items: center;
  border-radius: 11px;
  border: 1px solid rgba(6,182,212,.42);
  background: linear-gradient(140deg, rgba(6,182,212,.20), rgba(99,102,241,.14));
  box-shadow: 0 0 20px rgba(6,182,212,.20);
}
.dl-titulo {
  font-size: 1.34rem; font-weight: 800; letter-spacing: .12em;
  color: #F8FAFC; line-height: 1.1; margin: 0;
}
.dl-tag {
  display: inline-block; margin-left: .6rem; vertical-align: middle;
  font-family: var(--dl-mono); font-size: .6rem; font-weight: 700;
  letter-spacing: .13em; text-transform: uppercase;
  color: var(--dl-ciano);
  border: 1px solid rgba(6,182,212,.42);
  background: rgba(6,182,212,.10);
  padding: .2rem .5rem; border-radius: 5px;
}
.dl-subtitulo {
  margin: .22rem 0 0; font-size: .8rem; color: var(--dl-texto-fraco);
  letter-spacing: .01em;
}

/* ---------- LED de status pulsante ---------- */
.dl-status {
  display: inline-flex; align-items: center; gap: .6rem;
  padding: .5rem .95rem; border-radius: 999px;
  font-family: var(--dl-mono); font-size: .72rem; font-weight: 700;
  letter-spacing: .1em; text-transform: uppercase;
  border: 1px solid var(--dl-borda);
  background: rgba(15,23,42,.72);
  white-space: nowrap;
}
.dl-status.on  { color: var(--dl-esmeralda); border-color: rgba(16,185,129,.45); }
.dl-status.off { color: var(--dl-apagado); }
.dl-led {
  width: 9px; height: 9px; border-radius: 50%; flex: none;
  background: var(--dl-apagado);
}
.dl-status.on .dl-led {
  background: var(--dl-esmeralda);
  animation: dl-pulse 1.85s ease-in-out infinite;
}
@keyframes dl-pulse {
  0%   { box-shadow: 0 0 0 0 rgba(16,185,129,.62); opacity: 1; }
  70%  { box-shadow: 0 0 0 9px rgba(16,185,129,0); opacity: .82; }
  100% { box-shadow: 0 0 0 0 rgba(16,185,129,0); opacity: 1; }
}
/* Alerta: LED vermelho quando ha ameaca registrada. */
.dl-status.alerta { color: var(--dl-carmim); border-color: rgba(239,68,68,.48); }
.dl-status.alerta .dl-led {
  background: var(--dl-carmim);
  animation: dl-pulse-alerta 1.1s ease-in-out infinite;
}
@keyframes dl-pulse-alerta {
  0%   { box-shadow: 0 0 0 0 rgba(239,68,68,.66); }
  70%  { box-shadow: 0 0 0 10px rgba(239,68,68,0); }
  100% { box-shadow: 0 0 0 0 rgba(239,68,68,0); }
}
@media (prefers-reduced-motion: reduce) {
  .dl-status .dl-led { animation: none !important; }
}
"""

_CARDS = """
/* ---------- Cards de metrica (glassmorphism) ---------- */
.dl-card {
  position: relative;
  border: 1px solid var(--dl-borda);
  border-radius: 12px;
  background: linear-gradient(160deg, rgba(30,41,59,.72), rgba(15,23,42,.62));
  backdrop-filter: blur(9px); -webkit-backdrop-filter: blur(9px);
  padding: 1.15rem 1.25rem 1.2rem;
  height: 100%;
  overflow: hidden;
  transition: transform .18s ease, box-shadow .18s ease, border-color .18s ease;
}
.dl-card::before {
  content: ""; position: absolute; inset: 0 0 auto 0; height: 2px;
  background: var(--dl-acento, var(--dl-ciano));
}
.dl-card:hover {
  transform: translateY(-3px);
  border-color: var(--dl-acento, var(--dl-ciano));
  box-shadow: 0 14px 34px rgba(0,0,0,.46),
              0 0 0 1px var(--dl-acento-fraco, rgba(6,182,212,.20)),
              0 0 26px var(--dl-acento-fraco, rgba(6,182,212,.14));
}
.dl-card-topo {
  display: flex; align-items: center; justify-content: space-between;
  gap: .7rem; margin-bottom: .55rem;
}
.dl-card-rotulo {
  font-size: .66rem; font-weight: 700; letter-spacing: .13em;
  text-transform: uppercase; color: var(--dl-apagado);
}
.dl-card-icone {
  width: 30px; height: 30px; flex: none;
  display: grid; place-items: center; border-radius: 8px;
  background: var(--dl-acento-fraco, rgba(6,182,212,.12));
  border: 1px solid var(--dl-acento-borda, rgba(6,182,212,.28));
}
.dl-card-valor {
  font-family: var(--dl-mono); font-size: 1.72rem; font-weight: 700;
  line-height: 1.2; letter-spacing: -.02em;
  color: var(--dl-acento, var(--dl-ciano));
  margin: .1rem 0 .35rem;
  word-break: break-word;
}
.dl-card-valor.compacto { font-size: 1.3rem; }
.dl-card-nota { font-size: .78rem; color: var(--dl-texto-fraco); line-height: 1.45; }
"""

_STEPPER = """
/* ---------- Stepper horizontal conectado ---------- */
.dl-stepper {
  display: grid; grid-template-columns: 1fr auto 1fr auto 1fr;
  align-items: start; gap: .35rem;
  padding: 1.35rem 1.15rem 1.15rem;
  border: 1px solid var(--dl-borda); border-radius: 12px;
  background: linear-gradient(160deg, rgba(30,41,59,.55), rgba(15,23,42,.45));
  margin-bottom: .4rem;
}
.dl-passo { text-align: center; padding: 0 .35rem; }
.dl-passo-bolha {
  width: 42px; height: 42px; margin: 0 auto .6rem;
  display: grid; place-items: center; border-radius: 11px;
  font-family: var(--dl-mono); font-size: .82rem; font-weight: 700;
  border: 1px solid var(--dl-borda);
  background: rgba(15,23,42,.85);
  color: var(--dl-apagado);
  transition: all .25s ease;
}
.dl-passo.feito .dl-passo-bolha {
  border-color: rgba(16,185,129,.55); color: var(--dl-esmeralda);
  background: rgba(16,185,129,.10);
  box-shadow: 0 0 18px rgba(16,185,129,.20);
}
.dl-passo.atual .dl-passo-bolha {
  border-color: var(--dl-ciano); color: var(--dl-ciano);
  background: rgba(6,182,212,.12);
  box-shadow: 0 0 20px rgba(6,182,212,.28);
  animation: dl-pulse-passo 1.5s ease-in-out infinite;
}
@keyframes dl-pulse-passo {
  0%,100% { box-shadow: 0 0 16px rgba(6,182,212,.20); }
  50%     { box-shadow: 0 0 26px rgba(6,182,212,.42); }
}
.dl-passo-titulo {
  font-family: var(--dl-mono); font-size: .7rem; font-weight: 700;
  letter-spacing: .08em; text-transform: uppercase;
  color: var(--dl-apagado); margin-bottom: .28rem;
}
.dl-passo.feito .dl-passo-titulo { color: var(--dl-esmeralda); }
.dl-passo.atual .dl-passo-titulo { color: var(--dl-ciano); }
.dl-passo-desc {
  font-size: .76rem; color: var(--dl-texto-fraco); line-height: 1.42;
  max-width: 21ch; margin: 0 auto;
}
.dl-conector {
  height: 2px; margin-top: 21px; min-width: 26px;
  background: linear-gradient(90deg, var(--dl-borda), var(--dl-borda));
  border-radius: 2px; opacity: .8;
}
.dl-conector.ativo {
  background: linear-gradient(90deg, var(--dl-esmeralda), var(--dl-ciano));
  opacity: 1;
}
@media (max-width: 820px) {
  .dl-stepper { grid-template-columns: 1fr; }
  .dl-conector { display: none; }
  .dl-passo { padding-bottom: 1rem; }
}

/* ---------- Variante: linha do tempo vertical ---------- */
.dl-timeline {
  padding: 1.4rem 1.3rem 1rem;
  border: 1px solid var(--dl-borda); border-radius: 12px;
  background: linear-gradient(160deg, rgba(30,41,59,.55), rgba(15,23,42,.45));
  margin-bottom: .4rem;
}
.dl-tl-item {
  display: grid; grid-template-columns: 42px 1fr; gap: 1rem;
  position: relative; padding-bottom: 1.5rem;
}
.dl-tl-item:last-child { padding-bottom: 0; }
/* Trilho vertical ligando as bolhas. */
.dl-tl-item:not(:last-child)::before {
  content: ""; position: absolute; left: 20px; top: 46px; bottom: 4px;
  width: 2px; background: var(--dl-borda); border-radius: 2px;
}
.dl-tl-item.feito:not(:last-child)::before {
  background: linear-gradient(180deg, var(--dl-esmeralda), var(--dl-ciano));
}
.dl-tl-bolha {
  width: 42px; height: 42px; z-index: 1;
  display: grid; place-items: center; border-radius: 11px;
  font-family: var(--dl-mono); font-size: .82rem; font-weight: 700;
  border: 1px solid var(--dl-borda);
  background: var(--dl-fundo-alt); color: var(--dl-apagado);
  transition: all .25s ease;
}
.dl-tl-item.feito .dl-tl-bolha {
  border-color: var(--dl-esmeralda); color: var(--dl-esmeralda);
  box-shadow: 0 0 18px rgba(16,185,129,.22);
}
.dl-tl-item.atual .dl-tl-bolha {
  border-color: var(--dl-ciano); color: var(--dl-ciano);
  animation: dl-pulse-passo 1.5s ease-in-out infinite;
}
.dl-tl-corpo { padding-top: .35rem; }
.dl-tl-titulo {
  font-family: var(--dl-mono); font-size: .74rem; font-weight: 700;
  letter-spacing: .08em; text-transform: uppercase;
  color: var(--dl-apagado); margin-bottom: .25rem;
}
.dl-tl-item.feito .dl-tl-titulo { color: var(--dl-esmeralda); }
.dl-tl-item.atual .dl-tl-titulo { color: var(--dl-ciano); }
.dl-tl-desc { font-size: .82rem; color: var(--dl-texto-fraco); line-height: 1.5; }

/* ---------- Variante: grade compacta 3x1 ---------- */
.dl-grid {
  display: grid; grid-template-columns: repeat(3, 1fr); gap: .9rem;
  margin-bottom: .4rem;
}
.dl-grid-card {
  position: relative; overflow: hidden;
  border: 1px solid var(--dl-borda); border-radius: 12px;
  background: linear-gradient(160deg, rgba(30,41,59,.62), rgba(15,23,42,.5));
  padding: 1.3rem 1.1rem 1.15rem; text-align: center;
  transition: transform .18s ease, border-color .18s ease, box-shadow .18s ease;
}
.dl-grid-card::before {
  content: ""; position: absolute; inset: 0 0 auto 0; height: 3px;
  background: var(--dl-borda);
}
.dl-grid-card.feito::before { background: var(--dl-esmeralda); }
.dl-grid-card.atual::before { background: var(--dl-ciano); }
.dl-grid-card:hover { transform: translateY(-3px); border-color: var(--dl-ciano); }
.dl-grid-icone {
  width: 50px; height: 50px; margin: 0 auto .7rem;
  display: grid; place-items: center; border-radius: 13px;
  border: 1px solid var(--dl-borda); background: var(--dl-fundo-alt);
  transition: all .25s ease;
}
.dl-grid-card.feito .dl-grid-icone {
  border-color: var(--dl-esmeralda);
  box-shadow: 0 0 20px rgba(16,185,129,.22);
}
.dl-grid-card.atual .dl-grid-icone {
  border-color: var(--dl-ciano);
  animation: dl-pulse-passo 1.5s ease-in-out infinite;
}
.dl-grid-num {
  font-family: var(--dl-mono); font-size: .64rem; font-weight: 700;
  letter-spacing: .16em; color: var(--dl-apagado); margin-bottom: .3rem;
}
.dl-grid-titulo {
  font-family: var(--dl-mono); font-size: .76rem; font-weight: 700;
  letter-spacing: .07em; text-transform: uppercase;
  color: var(--dl-texto); margin-bottom: .35rem;
}
.dl-grid-card.feito .dl-grid-titulo { color: var(--dl-esmeralda); }
.dl-grid-card.atual .dl-grid-titulo { color: var(--dl-ciano); }
.dl-grid-desc { font-size: .78rem; color: var(--dl-texto-fraco); line-height: 1.45; }
@media (max-width: 820px) {
  .dl-grid { grid-template-columns: 1fr; }
}
"""

_TERMINAL = """
/* ---------- Painel estilo terminal ---------- */
.dl-term {
  border: 1px solid var(--dl-borda); border-radius: 12px;
  background: var(--dl-codigo);
  font-family: var(--dl-mono); font-size: .8rem;
  overflow: hidden; margin: .5rem 0 .2rem;
  box-shadow: 0 10px 30px rgba(0,0,0,.44);
}
.dl-term-barra {
  display: flex; align-items: center; gap: .5rem;
  padding: .5rem .85rem;
  background: rgba(30,41,59,.75);
  border-bottom: 1px solid var(--dl-borda);
}
.dl-term-ponto { width: 9px; height: 9px; border-radius: 50%; }
.dl-term-titulo {
  margin-left: .45rem; font-size: .67rem; font-weight: 700;
  letter-spacing: .12em; text-transform: uppercase; color: var(--dl-apagado);
}
.dl-term-corpo { padding: .85rem 1rem; line-height: 1.85; }
.dl-term-linha { display: flex; gap: .7rem; white-space: pre-wrap; }
.dl-term-hora { color: #475569; flex: none; }
.dl-term-tag  { color: var(--dl-ciano); flex: none; min-width: 15ch; }
.dl-term-msg  { color: var(--dl-texto); }
.dl-term-msg.ok    { color: var(--dl-esmeralda); }
.dl-term-msg.erro  { color: var(--dl-carmim); }
.dl-term-msg.aviso { color: #F59E0B; }
.dl-cursor {
  display: inline-block; width: 8px; height: 15px; vertical-align: -2px;
  background: var(--dl-ciano); animation: dl-blink 1.05s steps(2) infinite;
}
@keyframes dl-blink { 0%,100% { opacity: 1; } 50% { opacity: 0; } }

/* ---------- Cartao de evento (feed) ---------- */
.dl-evento-topo {
  display: flex; align-items: center; justify-content: space-between;
  gap: .8rem; flex-wrap: wrap; margin-bottom: .2rem;
}
.dl-selo {
  display: inline-flex; align-items: center; gap: .45rem;
  font-family: var(--dl-mono); font-size: .68rem; font-weight: 700;
  letter-spacing: .1em; text-transform: uppercase;
  padding: .3rem .65rem; border-radius: 6px;
  color: var(--dl-carmim);
  background: rgba(239,68,68,.11);
  border: 1px solid rgba(239,68,68,.34);
}
.dl-hora {
  font-family: var(--dl-mono); font-size: .76rem; color: var(--dl-apagado);
}
.dl-defesa {
  border-left: 2px solid var(--dl-ciano);
  background: linear-gradient(90deg, rgba(6,182,212,.12), rgba(6,182,212,.02));
  border-radius: 0 8px 8px 0;
  padding: .75rem .95rem; margin-top: .55rem;
}
.dl-defesa-titulo {
  font-family: var(--dl-mono); font-size: .69rem; font-weight: 700;
  letter-spacing: .1em; text-transform: uppercase; color: var(--dl-ciano);
  margin-bottom: .25rem;
}
.dl-vazio {
  border: 1px dashed rgba(16,185,129,.34); border-radius: 12px;
  background: rgba(16,185,129,.045);
  padding: 2.4rem 1.5rem; text-align: center;
}
.dl-vazio-titulo {
  font-family: var(--dl-mono); font-size: .95rem; font-weight: 700;
  letter-spacing: .08em; text-transform: uppercase;
  color: var(--dl-esmeralda); margin: .7rem 0 .35rem;
}
.dl-vazio-texto { color: var(--dl-texto-fraco); font-size: .87rem; line-height: 1.6; }
"""

_WIDGETS = """
/* ---------- Componentes nativos do Streamlit ---------- */

/* Abas */
[data-testid="stTabs"] [data-baseweb="tab-list"] {
  gap: .3rem; border-bottom: 1px solid var(--dl-borda);
  background: transparent; padding-bottom: 0;
}
[data-testid="stTabs"] button[data-baseweb="tab"] {
  height: 44px; padding: 0 1.15rem;
  background: transparent; border: none; border-radius: 8px 8px 0 0;
  color: var(--dl-apagado);
  font-family: var(--dl-fonte); font-size: .82rem; font-weight: 600;
  letter-spacing: .04em;
  transition: color .16s ease, background .16s ease;
}
[data-testid="stTabs"] button[data-baseweb="tab"]:hover {
  color: var(--dl-texto); background: rgba(30,41,59,.5);
}
[data-testid="stTabs"] button[data-baseweb="tab"][aria-selected="true"] {
  color: var(--dl-ciano); background: rgba(6,182,212,.08);
}
[data-testid="stTabs"] [data-baseweb="tab-highlight"] { background: var(--dl-ciano); }
[data-testid="stTabs"] [data-baseweb="tab-border"] { background: transparent; }

/* Containers com borda (st.container(border=True)) */
[data-testid="stVerticalBlockBorderWrapper"] {
  border-radius: 12px;
}
[data-testid="stMain"] [data-testid="stVerticalBlockBorderWrapper"]:has(> div > [data-testid="stVerticalBlock"]) {
  border-color: var(--dl-borda);
}

/* Botoes */
[data-testid="stMain"] .stButton > button {
  border-radius: 9px; font-family: var(--dl-fonte); font-weight: 600;
  letter-spacing: .03em; border: 1px solid var(--dl-borda);
  background: rgba(30,41,59,.7); color: var(--dl-texto);
  transition: all .18s ease;
}
[data-testid="stMain"] .stButton > button:hover:not(:disabled) {
  border-color: var(--dl-ciano); color: #fff;
  transform: translateY(-1px);
}
/* CTA primario: Simular Invasao */
[data-testid="stMain"] .stButton > button[kind="primary"],
[data-testid="stMain"] [data-testid="stBaseButton-primary"] {
  background: linear-gradient(100deg, #06B6D4 0%, #0EA5E9 55%, #6366F1 100%);
  border: none; color: #04121A;
  font-weight: 800; letter-spacing: .1em; text-transform: uppercase;
  font-size: .85rem; padding: .85rem 1.2rem;
  box-shadow: 0 8px 24px rgba(6,182,212,.30);
}
[data-testid="stMain"] .stButton > button[kind="primary"]:hover:not(:disabled),
[data-testid="stMain"] [data-testid="stBaseButton-primary"]:hover:not(:disabled) {
  box-shadow: 0 12px 34px rgba(6,182,212,.48);
  transform: translateY(-2px); filter: brightness(1.07);
}
[data-testid="stMain"] .stButton > button:disabled {
  opacity: .38; filter: grayscale(.75); box-shadow: none; transform: none;
}

/* Metricas nativas (usadas dentro dos cartoes de evento) */
[data-testid="stMetric"] {
  background: rgba(15,23,42,.55);
  border: 1px solid var(--dl-borda);
  border-radius: 9px; padding: .65rem .8rem;
}
[data-testid="stMetricLabel"] p {
  font-size: .66rem !important; font-weight: 700 !important;
  letter-spacing: .1em; text-transform: uppercase; color: var(--dl-apagado) !important;
}
[data-testid="stMetricValue"] {
  font-family: var(--dl-mono) !important; font-size: 1.05rem !important;
  font-weight: 700 !important; color: var(--dl-texto) !important;
}

/* Expanders */
[data-testid="stExpander"] {
  border: 1px solid var(--dl-borda); border-radius: 9px;
  background: rgba(15,23,42,.42); overflow: hidden;
}
/* Sem font-family aqui: o Streamlit desenha a seta do expander com uma
   ligadura de fonte de icones dentro do proprio <summary>. Trocar a familia
   quebra a ligadura e o nome do icone vaza como texto sobre o rotulo. */
[data-testid="stExpander"] summary {
  font-size: .82rem; font-weight: 600;
  letter-spacing: .04em; color: var(--dl-texto-fraco);
}
[data-testid="stExpander"] summary:hover { color: var(--dl-ciano); }

/* Blocos de codigo */
[data-testid="stCode"], pre {
  background: var(--dl-codigo) !important;
  border: 1px solid var(--dl-borda) !important;
  border-radius: 9px !important;
}
[data-testid="stCode"] code { font-size: .78rem !important; }

/* Alertas */
[data-testid="stAlert"] {
  border-radius: 9px; border-width: 1px; border-style: solid;
  background: rgba(15,23,42,.72);
  backdrop-filter: blur(6px);
}
[data-testid="stAlert"] p { font-size: .86rem; }
"""

_SIDEBAR = """
/* ---------- Barra lateral ---------- */
[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #0D1320 0%, #0B0F17 100%);
  border-right: 1px solid var(--dl-borda);
}
[data-testid="stSidebar"] [data-testid="stSidebarContent"] { padding-top: 1.3rem; }

.dl-sec {
  font-family: var(--dl-mono); font-size: .63rem; font-weight: 700;
  letter-spacing: .17em; text-transform: uppercase;
  color: var(--dl-apagado);
  display: flex; align-items: center; gap: .55rem;
  margin: .35rem 0 .75rem;
}
.dl-sec::after {
  content: ""; flex: 1; height: 1px;
  background: linear-gradient(90deg, var(--dl-borda), transparent);
}

/* Caixa de status do monitor */
.dl-monitor {
  border: 1px solid var(--dl-borda); border-radius: 11px;
  background: rgba(15,23,42,.68);
  padding: .95rem 1rem; margin-bottom: .85rem;
  position: relative; overflow: hidden;
}
.dl-monitor::before {
  content: ""; position: absolute; inset: 0 auto 0 0; width: 3px;
  background: var(--dl-apagado);
}
.dl-monitor.on::before { background: var(--dl-esmeralda); }
.dl-monitor-linha { display: flex; align-items: center; gap: .55rem; }
.dl-monitor-rotulo {
  font-family: var(--dl-mono); font-size: .74rem; font-weight: 700;
  letter-spacing: .1em; text-transform: uppercase; color: var(--dl-apagado);
}
.dl-monitor.on .dl-monitor-rotulo { color: var(--dl-esmeralda); }
.dl-monitor-nota {
  font-size: .75rem; color: var(--dl-texto-fraco);
  margin-top: .4rem; line-height: 1.45;
}

[data-testid="stSidebar"] .stButton > button {
  border-radius: 9px; font-weight: 600; letter-spacing: .04em;
  font-size: .82rem;
  border: 1px solid var(--dl-borda);
  background: rgba(30,41,59,.7); color: var(--dl-texto);
  transition: all .16s ease;
}
[data-testid="stSidebar"] .stButton > button:hover {
  border-color: var(--dl-ciano); color: #fff;
}
[data-testid="stSidebar"] .stButton > button[kind="primary"],
[data-testid="stSidebar"] [data-testid="stBaseButton-primary"] {
  background: linear-gradient(100deg, #10B981, #06B6D4);
  border: none; color: #04121A; font-weight: 700;
  box-shadow: 0 6px 18px rgba(16,185,129,.26);
}
[data-testid="stSidebar"] label p { font-size: .8rem !important; }
[data-testid="stSidebar"] [data-testid="stExpander"] {
  background: rgba(15,23,42,.5);
}

/* Rodape da barra lateral */
.dl-rodape {
  font-size: .71rem; color: var(--dl-apagado); line-height: 1.55;
  border-top: 1px solid var(--dl-borda); padding-top: .8rem; margin-top: .3rem;
}
"""


def css_completo() -> str:
    """Folha de estilo do painel, pronta para injecao via ``st.markdown``."""
    partes = (_FONTES, _BASE, _HEADER, _CARDS, _STEPPER, _TERMINAL, _WIDGETS, _SIDEBAR)
    return "<style>\n" + "\n".join(partes) + "\n</style>"

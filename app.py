"""Deception Loop - painel web (Enterprise SOC Dashboard).

Dashboard em Streamlit desenhado para publico NAO tecnico: executivos,
gestores e clientes. Traduz o ciclo isca -> IoC -> regra em linguagem
simples, com storytelling visual e explicacoes de cada termo tecnico.

O tema visual mora em :mod:`src.ui.styles` e :mod:`src.ui.components`;
este arquivo cuida do estado, dos dados e do fluxo da interface.

Execucao::

    python run_app.py          # recomendado (resolve o interpretador do venv)
    streamlit run app.py       # exige o venv ativado
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import streamlit as st

from src.bait.models import DEFAULT_SOURCE_IP, EventIoC
from src.engine.orchestrator import DeceptionLoopOrchestrator, GeneratedRules
from src.engine.rule_index import RegistroDeRegra, coletar_regras
from src.ui import components as ui
from src.ui.styles import css_completo
from src.ui.theme_engine import (
    ACENTO_PADRAO,
    ACENTOS,
    BOTAO_PADRAO,
    CARD_PADRAO,
    ESTILOS_BOTAO,
    ESTILOS_CARD,
    FONTE_PADRAO,
    FONTES,
    FUNDO_PADRAO,
    FUNDOS,
    LAYOUT_PADRAO,
    LAYOUTS,
    PRESET_CUSTOMIZADO,
    PRESET_PADRAO,
    PRESETS,
    css_dinamico,
    resolver_config,
)

BASE_DIR = Path(__file__).resolve().parent
HONEYPOT_DIR = BASE_DIR / "honeypot"
RULES_DIR = BASE_DIR / "rules"
TEMPLATES_DIR = BASE_DIR / "src" / "templates"

MAX_EVENTOS = 200
PAYLOAD_SIMULACAO = "arquivo_suspeito_simulado.exe"
CONTEUDO_SIMULACAO = (
    b"MZ\x90\x00\x03\x00\x00\x00"
    b"SIMULACAO DECEPTION LOOP - ARQUIVO FALSO, NAO EXECUTAVEL\n"
    b"Gerado pelo painel para demonstrar a deteccao automatica.\n"
)


# ======================================================================
# Estado compartilhado (sobrevive aos reruns do Streamlit)
# ======================================================================
@dataclass
class EventoPainel:
    """Um evento ja traduzido para exibicao ao publico leigo."""

    hora: str
    arquivo: str
    acao_invasor: str
    origem: str
    sha256: str
    tamanho: int
    regra_yara: str
    regra_firewall: str
    segundos_resposta: float


@dataclass
class EstadoPainel:
    """Ponte entre a thread do watchdog e o render do Streamlit.

    O orquestrador roda numa thread propria e escreve aqui; a interface le.
    Todo acesso e protegido por lock porque as duas coisas sao concorrentes.
    """

    eventos: deque = field(default_factory=lambda: deque(maxlen=MAX_EVENTOS))
    lock: threading.Lock = field(default_factory=threading.Lock)
    orquestrador: DeceptionLoopOrchestrator | None = None
    ligado_em: float | None = None
    ultimo_tempo_resposta: float = 0.0
    _marcador_ataque: float | None = None

    # -- escrita (thread do watchdog) ----------------------------------
    def registrar(self, regras: GeneratedRules) -> None:
        agora = time.monotonic()
        with self.lock:
            inicio = self._marcador_ataque
            self._marcador_ataque = None
        resposta = (agora - inicio) if inicio else 0.0

        ioc: EventIoC = regras.ioc
        acao = (
            f"Criou o arquivo '{ioc.file_name}' dentro da area monitorada"
            if ioc.event_type == "created"
            else f"Alterou o conteudo do arquivo-isca '{ioc.file_name}'"
        )
        evento = EventoPainel(
            hora=ioc.timestamp[11:19] or datetime.now().strftime("%H:%M:%S"),
            arquivo=ioc.file_name,
            acao_invasor=acao,
            origem=ioc.source_ip,
            sha256=ioc.sha256,
            tamanho=ioc.file_size,
            regra_yara=Path(regras.yara_rule_path).name,
            regra_firewall=Path(regras.firewall_rule_path).name,
            segundos_resposta=resposta,
        )
        with self.lock:
            self.eventos.appendleft(evento)
            if resposta:
                self.ultimo_tempo_resposta = resposta

    def marcar_inicio_do_ataque(self) -> None:
        """Cronometra a resposta a partir do instante em que a isca e tocada."""
        with self.lock:
            self._marcador_ataque = time.monotonic()

    # -- leitura (thread do Streamlit) ---------------------------------
    def listar(self) -> list[EventoPainel]:
        with self.lock:
            return list(self.eventos)

    def total(self) -> int:
        with self.lock:
            return len(self.eventos)

    @property
    def ativo(self) -> bool:
        return self.orquestrador is not None and self.orquestrador.is_running()


@st.cache_resource
def obter_estado() -> EstadoPainel:
    """Instancia unica por processo: sobrevive aos reruns da interface."""
    return EstadoPainel()


def ligar_armadilha(estado: EstadoPainel, source_ip: str, plataforma: str) -> None:
    if estado.ativo:
        return
    loop = DeceptionLoopOrchestrator(
        honeypot_dir=HONEYPOT_DIR,
        templates_dir=TEMPLATES_DIR,
        rules_dir=RULES_DIR,
        platform_target=plataforma,
        source_ip=source_ip,
    )
    loop.register_rule_callback(estado.registrar)
    loop.start()
    estado.orquestrador = loop
    estado.ligado_em = time.monotonic()


def desligar_armadilha(estado: EstadoPainel) -> None:
    if estado.orquestrador is not None:
        estado.orquestrador.stop()
        estado.orquestrador = None
        estado.ligado_em = None


# ======================================================================
# Traducao de termos tecnicos para linguagem de negocio
# ======================================================================
def explicar_regra(reg: RegistroDeRegra) -> str:
    """Texto em portugues simples explicando o que a protecao faz."""
    alvo = f"'{reg.file_name}'" if reg.file_name else "o arquivo detectado"
    if reg.eh_yara:
        return (
            f"Esta protecao funciona como a **ficha criminal** do arquivo {alvo}. "
            "Ela guarda a impressao digital exata do conteudo, entao qualquer outro "
            "computador da empresa passa a reconhecer esse mesmo arquivo "
            "**mesmo que o invasor troque o nome dele** — e pode entao bloquea-lo "
            "ou remove-lo automaticamente."
        )
    plataforma = "Windows" if reg.tipo.endswith("Win") else "Linux"
    ip = reg.ip or "a origem identificada"
    return (
        f"Esta protecao e uma **ordem de bloqueio** para o firewall ({plataforma}). "
        f"Ela corta toda a comunicacao com o endereco **{ip}**, de onde partiu a "
        "tentativa de acesso, impedindo que aquele computador continue conversando "
        "com a sua rede."
    )


def rotulo_tipo(reg: RegistroDeRegra) -> str:
    if reg.eh_yara:
        return "Identificacao do arquivo (antivirus)"
    return "Bloqueio de rede (firewall)"


def formatar_tamanho(n: int) -> str:
    return f"{n} bytes" if n < 1024 else f"{n / 1024:.1f} KB"


def _html(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)


def _layout() -> str:
    """Layout do passo a passo escolhido no Design Studio."""
    return st.session_state.get("ds_layout_ativo", LAYOUT_PADRAO)


def _fluxo(etapa: int) -> None:
    """Desenha o passo a passo no layout ativo."""
    _html(ui.fluxo(etapa, _layout()))


# ======================================================================
# Painel Principal
# ======================================================================
def secao_painel_principal(estado: EstadoPainel) -> None:
    eventos = estado.listar()
    regras = coletar_regras(RULES_DIR)

    # -- Cards de metrica ---------------------------------------------
    if eventos:
        valor_status = f"{len(eventos)} DETECTADA(S)"
        acento_status, icone_status = "vermelho", "alerta"
        nota_status = f"Ultima ocorrencia registrada as {eventos[0].hora}"
    elif estado.ativo:
        valor_status = "PROTEGIDO"
        acento_status, icone_status = "verde", "escudo_ok"
        nota_status = "Armadilha vigiando a pasta da isca em tempo real"
    else:
        valor_status = "PAUSADO"
        acento_status, icone_status = "cinza", "escudo"
        nota_status = "Ative o monitoramento no painel de controle a esquerda"

    tempo = estado.ultimo_tempo_resposta
    c1, c2, c3 = st.columns(3, gap="medium")
    with c1:
        _html(
            ui.card_metrica(
                "Status da Armadilha", valor_status, nota_status,
                acento_status, icone_status, compacto=bool(eventos),
            )
        )
    with c2:
        _html(
            ui.card_metrica(
                "Tempo de Resposta",
                f"{tempo:.2f}s" if tempo else "—",
                "Tempo que o sistema levou para criar a defesa"
                if tempo
                else "Nenhuma deteccao registrada nesta sessao",
                "ciano", "raio",
            )
        )
    with c3:
        _html(
            ui.card_metrica(
                "Protecoes Criadas", str(len(regras)),
                "Arquivos de defesa gerados automaticamente e prontos para uso",
                "ciano", "camadas",
            )
        )

    # -- Stepper -------------------------------------------------------
    st.write("")
    st.markdown("#### Como o sistema reage a uma invasao")
    st.caption(
        "Estas tres etapas acontecem sozinhas, em menos de dois segundos, "
        "sem ninguem precisar intervir."
    )
    _fluxo(3 if eventos else 0)

    # -- Acao ----------------------------------------------------------
    st.write("")
    st.markdown("#### Ver o sistema funcionando")
    st.caption(
        "O botao abaixo cria um arquivo suspeito de mentira dentro da armadilha, "
        "so para voce ver a defesa sendo construida em tempo real. "
        "E totalmente seguro: nada e executado e nenhum dado real e usado."
    )
    if st.button(
        "Simular Invasao em 1 Clique",
        type="primary", use_container_width=True,
        disabled=not estado.ativo,
        help="Disponivel quando o monitoramento esta ativo (painel de controle).",
    ):
        executar_simulacao(estado)

    # A tela se atualiza sozinha a cada 2s; sem guardar o resultado, o aviso de
    # sucesso da simulacao desapareceria logo apos aparecer.
    resultado = st.session_state.get("sim_resultado")
    if resultado:
        _fluxo(3 if resultado["ok"] else 1)
        if resultado["ok"]:
            _html(
                ui.terminal(
                    "Resultado da simulacao",
                    [
                        (resultado["quando"], "bait.monitor", "Isca tocada - evento capturado", ""),
                        (resultado["quando"], "engine.extractor", "Identificacao unica extraida do conteudo", ""),
                        (resultado["quando"], "engine.generator", "Regra de antivirus gerada e validada", "ok"),
                        (resultado["quando"], "engine.generator", "Script de bloqueio de rede gerado", "ok"),
                        (resultado["quando"], "orchestrator",
                         f"CICLO CONCLUIDO EM {resultado['tempo']:.2f}s - ameaca imunizada", "ok"),
                    ],
                )
            )
        else:
            _html(
                ui.terminal(
                    "Resultado da simulacao",
                    [
                        (resultado["quando"], "orchestrator",
                         "Deteccao nao registrada dentro do tempo esperado", "erro"),
                        (resultado["quando"], "diagnostico",
                         "Verifique se o monitoramento continua ativo", "aviso"),
                    ],
                )
            )

    if not estado.ativo:
        st.info(
            "O monitoramento esta pausado. Ative a protecao no menu lateral, "
            "a esquerda, para habilitar a simulacao.",
            icon="ℹ️",
        )


def executar_simulacao(estado: EstadoPainel) -> None:
    """Roda a simulacao mostrando cada etapa da historia em tempo real."""
    if estado.orquestrador is None:
        return

    antes = estado.total()
    palco = st.empty()
    alvo = HONEYPOT_DIR / PAYLOAD_SIMULACAO
    # Remove residuo de simulacao anterior: conteudo identico seria (corretamente)
    # reconhecido como ja conhecido e nao geraria um novo alerta.
    alvo.unlink(missing_ok=True)
    time.sleep(0.4)

    agora = lambda: datetime.now().strftime("%H:%M:%S")  # noqa: E731

    with palco.container():
        _fluxo(0)
        _html(
            ui.terminal(
                "Simulacao em andamento",
                [(agora(), "bait.monitor", "Aguardando contato com a isca...", "")],
                cursor=True,
            )
        )
    estado.marcar_inicio_do_ataque()
    alvo.write_bytes(CONTEUDO_SIMULACAO)

    with palco.container():
        _fluxo(1)
        _html(
            ui.terminal(
                "Simulacao em andamento",
                [
                    (agora(), "bait.monitor", "Isca tocada - evento capturado", "ok"),
                    (agora(), "engine.extractor", "Extraindo identificacao unica do conteudo...", ""),
                ],
                cursor=True,
            )
        )

    limite = time.monotonic() + 10.0
    while time.monotonic() < limite and estado.total() == antes:
        time.sleep(0.1)

    detectou = estado.total() > antes
    alvo.unlink(missing_ok=True)
    palco.empty()

    st.session_state["sim_resultado"] = {
        "ok": detectou,
        "tempo": estado.listar()[0].segundos_resposta if detectou else 0.0,
        "quando": agora(),
    }
    if detectou:
        st.balloons()


# ======================================================================
# Linha do Tempo
# ======================================================================
def cartao_evento(ev: EventoPainel) -> None:
    """Cartao estilo feed, um por invasao detectada."""
    with st.container(border=True):
        _html(
            f"""
            <div class="dl-evento-topo">
              <span class="dl-selo">{ui.icone('alvo', ui.cor('carmim'), 13, 2)} Invasor detectado</span>
              <span class="dl-hora">{ev.hora}</span>
            </div>
            """
        )
        st.markdown(f"**O que a pessoa tentou fazer:** {ev.acao_invasor}")

        c1, c2, c3 = st.columns(3)
        c1.metric(
            "Origem do acesso", ev.origem,
            help="Endereco do computador associado ao acesso. Neste ambiente de "
                 "demonstracao e um valor simulado.",
        )
        c2.metric(
            "Tamanho do arquivo", formatar_tamanho(ev.tamanho),
            help="Tamanho do arquivo que o invasor deixou ou alterou.",
        )
        c3.metric(
            "Tempo de reacao",
            f"{ev.segundos_resposta:.2f}s" if ev.segundos_resposta else "instantaneo",
            help="Tempo entre a isca ser tocada e as protecoes estarem salvas em disco.",
        )

        _html(
            f"""
            <div class="dl-defesa">
              <div class="dl-defesa-titulo">
                {ui.icone('cadeado', ui.cor('ciano'), 12, 2)} Acao defensiva automatica
              </div>
              <span style="color:{ui.cor('texto_fraco')};font-size:.87rem;">
                Bloqueio de firewall e assinatura de antivirus gerados com sucesso.
              </span>
            </div>
            """
        )

        with st.expander("Ver detalhes tecnicos deste evento"):
            st.write("**Digital Unica do Arquivo (Hash SHA256)**")
            st.caption(
                "Como uma impressao digital: dois arquivos com o mesmo conteudo tem "
                "a mesma digital, e qualquer alteracao muda a digital por completo."
            )
            st.code(ev.sha256, language=None)
            st.write("**Arquivos de protecao gerados**")
            st.write(f"- Identificacao (YARA): `{ev.regra_yara}`")
            st.write(f"- Bloqueio (firewall): `{ev.regra_firewall}`")


def secao_linha_do_tempo(estado: EstadoPainel) -> None:
    eventos = estado.listar()
    st.markdown("#### Linha do Tempo da Invasao")
    st.caption(
        "Cada cartao abaixo e uma tentativa de acesso a armadilha, do mais "
        "recente para o mais antigo."
    )

    if not eventos:
        _html(
            f"""
            <div class="dl-vazio">
              {ui.icone('escudo_ok', ui.cor('esmeralda'), 40, 1.4)}
              <div class="dl-vazio-titulo">Nenhuma invasao registrada</div>
              <div class="dl-vazio-texto">
                A armadilha esta montada e ninguem mexeu nela nesta sessao.<br>
                Use o botao <b>Simular Invasao em 1 Clique</b> no Painel Principal
                para ver como o sistema reage.
              </div>
            </div>
            """
        )
        return

    for evento in eventos:
        cartao_evento(evento)


# ======================================================================
# Protecoes Criadas
# ======================================================================
def secao_protecoes() -> None:
    regras = coletar_regras(RULES_DIR)
    st.markdown("#### Central de Protecoes Geradas")
    st.caption(
        "Estes sao os arquivos de defesa que o sistema criou sozinho. "
        "Eles podem ser distribuidos para os demais computadores da empresa."
    )

    if not regras:
        st.info(
            "Nenhuma protecao criada ainda. Assim que a armadilha detectar algo, "
            "os arquivos de defesa aparecem aqui automaticamente.",
            icon="ℹ️",
        )
        return

    qtd_yara = sum(1 for r in regras if r.eh_yara)
    c1, c2 = st.columns(2, gap="medium")
    with c1:
        _html(
            ui.card_metrica(
                "Identificacoes de arquivo", str(qtd_yara),
                "Ensinam o antivirus a reconhecer o arquivo pelo conteudo, "
                "mesmo que ele mude de nome",
                "ciano", "impressao",
            )
        )
    with c2:
        _html(
            ui.card_metrica(
                "Bloqueios de rede", str(len(regras) - qtd_yara),
                "Cortam a comunicacao da rede com a origem do ataque",
                "vermelho", "barreira",
            )
        )
    st.write("")

    for reg in regras:
        with st.container(border=True):
            cor_tipo = ui.cor("ciano") if reg.eh_yara else ui.cor("carmim")
            nome_icone = "impressao" if reg.eh_yara else "barreira"
            _html(
                f"""
                <div class="dl-evento-topo">
                  <span class="dl-selo" style="color:{cor_tipo};
                        background:{cor_tipo}22;border-color:{cor_tipo}55;">
                    {ui.icone(nome_icone, cor_tipo, 13, 2)} {rotulo_tipo(reg)}
                  </span>
                  <span class="dl-hora">{reg.criada_em.replace('T', ' ')[:19]}</span>
                </div>
                """
            )
            st.markdown(explicar_regra(reg))

            d1, d2 = st.columns(2)
            d1.markdown(f"**Arquivo de protecao**  \n`{reg.arquivo}`")
            if reg.eh_yara:
                d2.markdown(
                    f"**Digital Unica do Arquivo**  \n`{reg.sha256[:24]}...`"
                )
            else:
                d2.markdown(f"**Endereco bloqueado**  \n`{reg.ip or '-'}`")

            with st.expander("Ver Codigo Tecnico"):
                st.caption(
                    "Conteudo real do arquivo de protecao, no formato que as "
                    "ferramentas de seguranca entendem."
                )
                st.code(reg.conteudo(), language="yara" if reg.eh_yara else "bash")
                if not reg.eh_yara:
                    st.warning(
                        "Este script altera a configuracao de rede e exige "
                        "privilegio de administrador. Revise com a equipe de TI "
                        "antes de executar.",
                        icon="⚠️",
                    )


# ======================================================================
# Como Funciona
# ======================================================================
def secao_como_funciona() -> None:
    st.markdown("#### Como isso funciona, em linguagem simples")
    st.markdown(
        """
Imagine uma **carteira falsa deixada de proposito** em cima da mesa do escritorio.
Ninguem da empresa tem motivo para mexer nela. Se alguem pegar, voce sabe
imediatamente que aquela pessoa nao deveria estar ali.

O Deception Loop faz o mesmo com arquivos de computador:

1. **A isca.** Deixamos um arquivo com nome atraente, como
   `senhas_confidenciais.txt`, numa pasta vigiada. As senhas dentro dele sao
   **falsas** e nao dao acesso a nada.
2. **O alarme.** Nenhum funcionario tem razao para abrir ou alterar esse arquivo.
   Por isso, qualquer mexida e suspeita — o que praticamente elimina alarme falso.
3. **A resposta automatica.** Em vez de so avisar, o sistema tira uma
   "impressao digital" do que foi deixado ali e monta duas defesas na hora.
4. **O aprendizado.** Essas defesas valem para **toda a empresa**. O ataque a
   uma maquina ensina todas as outras a se protegerem.
        """
    )
    st.divider()
    st.markdown("##### Termos que voce vai ver por aqui")
    for termo, texto in [
        ("Isca / Honeypot",
         "Arquivo falso deixado de proposito para atrair e revelar um invasor."),
        ("Digital Unica do Arquivo (Hash SHA256)",
         "Um codigo que identifica o conteudo de um arquivo, como uma impressao "
         "digital. Muda por completo se uma unica letra do arquivo mudar."),
        ("Assinatura de antivirus (regra YARA)",
         "A ficha que permite a um antivirus reconhecer um arquivo malicioso "
         "pelo conteudo, mesmo que o nome dele seja trocado."),
        ("Bloqueio de firewall",
         "Ordem que corta a comunicacao da rede com um computador especifico."),
    ]:
        with st.expander(termo):
            st.write(texto)


# ======================================================================
# Barra lateral
# ======================================================================
def design_system_lab() -> dict:
    """Laboratorio de design: presets de 1 clique + customizacao granular.

    Fica no topo da barra lateral e roda ANTES do resto do render, porque o
    CSS de tema precisa ser injetado antes de qualquer componente aparecer.
    """
    with st.sidebar.expander("🎨 DESIGN SYSTEM LAB", expanded=True):
        preset = st.selectbox(
            "Preset Completo (Estilo de Interface)",
            options=list(PRESETS),
            index=list(PRESETS).index(PRESET_PADRAO),
            key="ds_preset",
            help="Cada preset troca cores, fontes, cards, layout e botoes de "
                 "uma vez. Escolha 'Customizado' para liberar os controles "
                 "individuais abaixo.",
        )

        manual = preset == PRESET_CUSTOMIZADO
        if manual:
            st.divider()
            _html(ui.secao("Cores e Fundo"))
            fundo = st.selectbox(
                "Fundo", options=list(FUNDOS),
                index=list(FUNDOS).index(FUNDO_PADRAO), key="ds_fundo",
                help="Familia de superficie: define fundo, cards, bordas e "
                     "cor de texto.",
            )
            accent = st.selectbox(
                "Cor de destaque (accent)", options=list(ACENTOS),
                index=list(ACENTOS).index(ACENTO_PADRAO), key="ds_accent",
                help="Cor dos realces: bordas de card, LED ativo, botao "
                     "principal e icones.",
            )

            _html(ui.secao("Tipografia"))
            fonte = st.selectbox(
                "Familia tipografica", options=list(FONTES),
                index=list(FONTES).index(FONTE_PADRAO), key="ds_fonte",
                help="Moderna/Tech: Inter + JetBrains Mono. Geometrica: "
                     "Poppins + Space Mono. Minimalista: Montserrat + Fira Code.",
            )

            _html(ui.secao("Componentes"))
            card = st.radio(
                "Estilo dos cards", options=ESTILOS_CARD,
                index=ESTILOS_CARD.index(CARD_PADRAO), key="ds_card",
                help="Glassmorphism: translucido com desfoque. Flat Minimal: "
                     "solido sem sombra. Neon Glow: borda neon pulsante. "
                     "Neumorphism: relevo suave em 3D.",
            )
            botao = st.radio(
                "Estilo dos botoes", options=ESTILOS_BOTAO,
                index=ESTILOS_BOTAO.index(BOTAO_PADRAO), key="ds_botao",
                help="Aplicado ao botao principal 'Simular Invasao'.",
            )
            layout = st.radio(
                "Layout do passo a passo", options=LAYOUTS,
                index=LAYOUTS.index(LAYOUT_PADRAO), key="ds_layout",
                help="Como a secao 'Como o sistema reage' e desenhada.",
            )
        else:
            fundo, accent = FUNDO_PADRAO, ACENTO_PADRAO
            fonte, card = FONTE_PADRAO, CARD_PADRAO
            layout, botao = LAYOUT_PADRAO, BOTAO_PADRAO
            cfg_preview = PRESETS[preset]
            st.caption(
                f"**{cfg_preview['card']}** · **{cfg_preview['fonte']}** · "
                f"**{cfg_preview['layout']}** · botao **{cfg_preview['botao']}**"
            )

        st.caption(
            "As mudancas valem so para esta sessao do navegador e nao afetam "
            "a deteccao nem as regras ja geradas."
        )

    return resolver_config(preset, fundo, accent, fonte, card, layout, botao)


def barra_lateral(estado: EstadoPainel) -> None:
    with st.sidebar:
        _html(ui.secao("Painel de Controle"))
        _html(ui.caixa_monitor(estado.ativo))

        if estado.ativo:
            if st.button("Pausar monitoramento", use_container_width=True):
                desligar_armadilha(estado)
                st.rerun()
        else:
            if st.button(
                "Ativar monitoramento", type="primary", use_container_width=True
            ):
                ligar_armadilha(
                    estado,
                    st.session_state.get("cfg_ip", DEFAULT_SOURCE_IP),
                    st.session_state.get("cfg_plataforma", "windows"),
                )
                st.rerun()

        st.write("")
        _html(ui.secao("Configuracoes do Monitor"))
        st.text_input(
            "Endereco de origem (simulado)", value=DEFAULT_SOURCE_IP,
            key="cfg_ip", disabled=estado.ativo,
            help="Valor atribuido aos alertas. Como a vigilancia e local, este "
                 "endereco e uma simulacao e nao a origem real do acesso.",
        )
        st.selectbox(
            "Tipo de firewall da empresa",
            options=["windows", "linux_iptables", "linux_nft"],
            key="cfg_plataforma", disabled=estado.ativo,
            help="Define o formato dos scripts de bloqueio gerados.",
        )
        st.toggle(
            "Atualizacao automatica", value=True, key="cfg_auto",
            help="Atualiza a tela a cada 2 segundos para mostrar novos alertas "
                 "assim que eles acontecem.",
        )

        st.write("")
        _html(ui.secao("Diretorios"))
        st.caption(f"Isca: `{HONEYPOT_DIR.name}/`")
        st.caption(f"Protecoes: `{RULES_DIR.name}/`")

        st.write("")
        _html(
            '<div class="dl-rodape">Ambiente de demonstracao. Os scripts de '
            "bloqueio sao <b>gerados, nunca executados</b> automaticamente.</div>"
        )


# ======================================================================
# Aplicacao
# ======================================================================
def main() -> None:
    st.set_page_config(
        page_title="Deception Loop - Enterprise SOAR",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    # Ordem importa: estrutura primeiro, tema depois (o tema sobrescreve os
    # tokens), e o Design Studio antes de qualquer componente ser desenhado.
    _html(css_completo())
    config = design_system_lab()
    _html(f"<style>{css_dinamico(config)}</style>")
    # Os SVGs e estilos inline sao montados em Python: precisam da paleta ativa.
    ui.set_paleta(config["tokens"])
    st.session_state["ds_layout_ativo"] = config["layout"]

    estado = obter_estado()
    barra_lateral(estado)
    _html(ui.topbar(ativo=estado.ativo, em_alerta=estado.total() > 0))

    aba1, aba2, aba3, aba4 = st.tabs([
        "Painel Principal",
        f"Linha do Tempo ({estado.total()})",
        "Protecoes Criadas",
        "Como Funciona",
    ])
    with aba1:
        secao_painel_principal(estado)
    with aba2:
        secao_linha_do_tempo(estado)
    with aba3:
        secao_protecoes()
    with aba4:
        secao_como_funciona()

    # Atualizacao periodica: os alertas chegam por uma thread de fundo, entao a
    # interface precisa se redesenhar sozinha para mostra-los sem clique.
    if st.session_state.get("cfg_auto", True) and estado.ativo:
        time.sleep(2)
        st.rerun()


def rodando_no_streamlit() -> bool:
    """True quando este processo foi iniciado por ``streamlit run``.

    Serve para os scripts de terminal do projeto (``main.py`` e
    ``demo_recording.py``) perceberem que foram apontados por engano como
    arquivo principal de um deploy e delegarem para o painel. Sem isso, eles
    rodariam como script comum, sem criar nenhum elemento Streamlit — e o
    resultado na tela seria uma pagina em branco.
    """
    try:
        from streamlit.runtime.scriptrunner import get_script_run_ctx

        return get_script_run_ctx() is not None
    except Exception:
        return False


if __name__ == "__main__":
    main()

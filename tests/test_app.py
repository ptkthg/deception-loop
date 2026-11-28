"""Testes do painel web (app.py) e do indice de regras compartilhado."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

import app as painel
from src.bait.models import EVENT_CREATED, EVENT_MODIFIED, EventIoC
from src.engine.orchestrator import GeneratedRules
from src.engine.rule_index import (
    TIPO_FW_WINDOWS,
    TIPO_YARA,
    coletar_regras,
    ler_regra_firewall,
    ler_regra_yara,
)
from src.engine.rule_generator import RuleGenerator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REAL_TEMPLATES = PROJECT_ROOT / "src" / "templates"
APP_PATH = PROJECT_ROOT / "app.py"

CONTEUDO = b"conteudo de teste para o painel web"


@pytest.fixture
def ioc() -> EventIoC:
    import hashlib

    return EventIoC(
        file_path=r"D:\honeypot\dump.exe",
        file_name="dump.exe",
        sha256=hashlib.sha256(CONTEUDO).hexdigest(),
        file_size=len(CONTEUDO),
        timestamp="2026-08-14T19:30:00-03:00",
        source_ip="192.168.1.100",
        event_type=EVENT_CREATED,
    )


@pytest.fixture
def regras_geradas(ioc: EventIoC, tmp_path: Path) -> tuple[Path, list]:
    """Gera um par real de regras num diretorio temporario."""
    saida = tmp_path / "rules"
    gerador = RuleGenerator(REAL_TEMPLATES, saida)
    gerador.process_ioc(ioc, platform_target="windows")
    return saida, coletar_regras(saida)


# ----------------------------------------------------------------------
# 1. Indice de regras (compartilhado entre CLI e painel)
# ----------------------------------------------------------------------
class TestIndiceDeRegras:
    def test_le_ambos_os_artefatos(self, regras_geradas: tuple[Path, list]) -> None:
        _, registros = regras_geradas
        tipos = {r.tipo for r in registros}
        assert tipos == {TIPO_YARA, TIPO_FW_WINDOWS}

    def test_extrai_metadados_da_regra_yara(
        self, regras_geradas: tuple[Path, list], ioc: EventIoC
    ) -> None:
        _, registros = regras_geradas
        yara_reg = next(r for r in registros if r.eh_yara)
        assert yara_reg.sha256 == ioc.sha256
        assert yara_reg.ip == ioc.source_ip
        assert yara_reg.file_name == "dump.exe"
        assert yara_reg.nome.startswith("DL_Bait_")

    def test_extrai_metadados_do_script_de_firewall(
        self, regras_geradas: tuple[Path, list], ioc: EventIoC
    ) -> None:
        _, registros = regras_geradas
        fw = next(r for r in registros if not r.eh_yara)
        assert fw.ip == "192.168.1.100"
        assert fw.sha256 == ioc.sha256
        # O nome do arquivo-isca vem do campo "Motivo" do cabecalho.
        assert fw.file_name == "dump.exe"

    def test_conteudo_devolve_o_codigo_fonte(
        self, regras_geradas: tuple[Path, list]
    ) -> None:
        _, registros = regras_geradas
        yara_reg = next(r for r in registros if r.eh_yara)
        assert 'import "hash"' in yara_reg.conteudo()

    def test_diretorio_inexistente_devolve_lista_vazia(self, tmp_path: Path) -> None:
        assert coletar_regras(tmp_path / "nao_existe") == []

    def test_ignora_arquivos_de_outras_extensoes(self, tmp_path: Path) -> None:
        (tmp_path / "leiame.txt").write_text("nao e uma regra", encoding="utf-8")
        assert coletar_regras(tmp_path) == []

    def test_arquivo_sem_metadados_nao_quebra(self, tmp_path: Path) -> None:
        """Um .yar escrito a mao, sem bloco meta, ainda deve ser listado."""
        (tmp_path / "manual.yar").write_text(
            "rule RegraManual { condition: true }", encoding="utf-8"
        )
        registros = coletar_regras(tmp_path)
        assert len(registros) == 1
        assert registros[0].nome == "RegraManual"
        assert registros[0].sha256 == ""
        assert registros[0].criada_em  # cai no mtime do arquivo

    def test_ordena_do_mais_recente_para_o_mais_antigo(self, tmp_path: Path) -> None:
        (tmp_path / "a.yar").write_text(
            'rule A {\nmeta:\n date = "2026-01-01T00:00:00"\ncondition: true }',
            encoding="utf-8",
        )
        (tmp_path / "b.yar").write_text(
            'rule B {\nmeta:\n date = "2026-08-01T00:00:00"\ncondition: true }',
            encoding="utf-8",
        )
        assert [r.nome for r in coletar_regras(tmp_path)] == ["B", "A"]


# ----------------------------------------------------------------------
# 2. Traducao para linguagem de negocio
# ----------------------------------------------------------------------
class TestLinguagemParaLeigos:
    def test_explicacao_yara_evita_jargao(
        self, regras_geradas: tuple[Path, list]
    ) -> None:
        _, registros = regras_geradas
        texto = painel.explicar_regra(next(r for r in registros if r.eh_yara))
        assert "dump.exe" in texto
        assert "troque o nome" in texto
        # Nao pode vazar jargao cru para o publico leigo.
        for jargao in ("SHA256", "YARA", "IoC", "filesize"):
            assert jargao not in texto

    def test_explicacao_firewall_cita_o_ip(
        self, regras_geradas: tuple[Path, list]
    ) -> None:
        _, registros = regras_geradas
        texto = painel.explicar_regra(next(r for r in registros if not r.eh_yara))
        assert "192.168.1.100" in texto
        assert "firewall" in texto.lower()

    def test_rotulos_sao_descritivos(self, regras_geradas: tuple[Path, list]) -> None:
        _, registros = regras_geradas
        rotulos = {painel.rotulo_tipo(r) for r in registros}
        assert rotulos == {
            "Identificacao do arquivo (antivirus)",
            "Bloqueio de rede (firewall)",
        }

    @pytest.mark.parametrize(
        "entrada,esperado", [(0, "0 bytes"), (512, "512 bytes"), (2048, "2.0 KB")]
    )
    def test_formatacao_de_tamanho(self, entrada: int, esperado: str) -> None:
        assert painel.formatar_tamanho(entrada) == esperado


# ----------------------------------------------------------------------
# 3. Estado do painel (ponte entre thread do watchdog e a interface)
# ----------------------------------------------------------------------
class TestEstadoPainel:
    def _regras(self, ioc: EventIoC) -> GeneratedRules:
        return GeneratedRules(
            ioc=ioc,
            # GeneratedRules carries paths produced by the current host OS.
            yara_rule_path=str(Path("rules") / "yara_abc.yar"),
            firewall_rule_path=str(Path("rules") / "firewall_block_x.ps1"),
        )

    def test_registra_evento_traduzido(self, ioc: EventIoC) -> None:
        estado = painel.EstadoPainel()
        estado.registrar(self._regras(ioc))

        evento = estado.listar()[0]
        assert evento.arquivo == "dump.exe"
        assert evento.origem == "192.168.1.100"
        assert "Criou o arquivo" in evento.acao_invasor
        assert evento.regra_yara == "yara_abc.yar"

    def test_evento_de_modificacao_tem_texto_proprio(self, ioc: EventIoC) -> None:
        ioc.event_type = EVENT_MODIFIED
        estado = painel.EstadoPainel()
        estado.registrar(self._regras(ioc))
        assert "Alterou o conteudo" in estado.listar()[0].acao_invasor

    def test_mais_recente_aparece_primeiro(self, ioc: EventIoC) -> None:
        estado = painel.EstadoPainel()
        estado.registrar(self._regras(ioc))
        segundo = EventIoC(
            file_path="/x", file_name="segundo.exe", sha256="ab" * 32,
            file_size=9, event_type=EVENT_CREATED,
        )
        estado.registrar(self._regras(segundo))
        assert estado.listar()[0].arquivo == "segundo.exe"

    def test_cronometro_mede_o_tempo_de_resposta(self, ioc: EventIoC) -> None:
        estado = painel.EstadoPainel()
        estado.marcar_inicio_do_ataque()
        estado.registrar(self._regras(ioc))
        assert estado.ultimo_tempo_resposta > 0

    def test_cronometro_usa_relogio_preciso_e_aceita_inicio_zero(self, ioc: EventIoC, monkeypatch) -> None:
        instantes = iter([0.0, 0.125])
        monkeypatch.setattr(painel.time, "perf_counter", lambda: next(instantes))
        estado = painel.EstadoPainel()
        estado.marcar_inicio_do_ataque()
        estado.registrar(self._regras(ioc))
        assert estado.ultimo_tempo_resposta == 0.125

    def test_sem_marcador_o_tempo_fica_zerado(self, ioc: EventIoC) -> None:
        estado = painel.EstadoPainel()
        estado.registrar(self._regras(ioc))
        assert estado.listar()[0].segundos_resposta == 0.0

    def test_inativo_quando_nao_ha_orquestrador(self) -> None:
        assert painel.EstadoPainel().ativo is False

    def test_escrita_concorrente_nao_perde_evento(self, ioc: EventIoC) -> None:
        """O watchdog escreve de outra thread enquanto a interface le."""
        estado = painel.EstadoPainel()
        regras = self._regras(ioc)

        def escrever() -> None:
            for _ in range(50):
                estado.registrar(regras)

        threads = [threading.Thread(target=escrever) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert estado.total() == 200

    def test_limite_de_eventos_e_respeitado(self, ioc: EventIoC) -> None:
        estado = painel.EstadoPainel()
        regras = self._regras(ioc)
        for _ in range(painel.MAX_EVENTOS + 25):
            estado.registrar(regras)
        assert estado.total() == painel.MAX_EVENTOS


# ----------------------------------------------------------------------
# 4. A interface abre sem erros (execucao real via AppTest do Streamlit)
# ----------------------------------------------------------------------
class TestAberturaDaInterface:
    @pytest.fixture(autouse=True)
    def _limpa_cache(self):
        import streamlit as st

        st.cache_resource.clear()
        yield
        st.cache_resource.clear()

    def _abrir(self):
        from streamlit.testing.v1 import AppTest

        teste = AppTest.from_file(str(APP_PATH), default_timeout=60)
        teste.run()
        return teste

    def test_app_abre_sem_excecao(self) -> None:
        teste = self._abrir()
        assert not teste.exception, [str(e) for e in teste.exception]

    def test_exibe_as_quatro_abas(self) -> None:
        teste = self._abrir()
        rotulos = " ".join(t.label for t in teste.tabs)
        for esperado in ("Painel Principal", "Linha do Tempo", "Protecoes", "Como Funciona"):
            assert esperado in rotulos

    def test_comeca_com_a_armadilha_desligada(self) -> None:
        """Sem isso o app subiria vigiando disco sozinho ao abrir."""
        teste = self._abrir()
        assert painel.obter_estado().ativo is False

    def test_botao_de_simulacao_desabilitado_com_armadilha_off(self) -> None:
        teste = self._abrir()
        simular = [b for b in teste.button if "Simular" in b.label]
        assert simular and simular[0].disabled is True

    def test_orienta_o_usuario_a_ligar_a_protecao(self) -> None:
        teste = self._abrir()
        textos = " ".join(i.value for i in teste.info)
        assert "menu lateral" in textos

    def test_nao_ha_alerta_falso_ao_abrir(self) -> None:
        teste = self._abrir()
        assert not teste.error, [e.value for e in teste.error]

    def test_o_tema_e_injetado_no_app_em_execucao(self) -> None:
        """Prova que o CSS chega ao render, nao so que a funcao existe."""
        teste = self._abrir()
        markdown = " ".join(m.value for m in teste.markdown)
        assert "@keyframes dl-pulse" in markdown
        assert "JetBrains+Mono" in markdown

    def test_cabecalho_de_marca_e_renderizado(self) -> None:
        teste = self._abrir()
        markdown = " ".join(m.value for m in teste.markdown)
        assert "DECEPTION LOOP" in markdown
        assert "Enterprise SOAR v1.0" in markdown
        # Armadilha inicia desligada -> LED apagado, nunca "em operacao".
        assert "SISTEMA PAUSADO" in markdown
        assert "SISTEMA EM OPERACAO" not in markdown

    def test_stepper_e_cards_aparecem_no_painel(self) -> None:
        teste = self._abrir()
        markdown = " ".join(m.value for m in teste.markdown)
        assert "dl-stepper" in markdown
        assert "Imunizacao Automatica" in markdown
        # Sem contagem exata: a aba "Protecoes" renderiza cards adicionais
        # quando ha regras em rules/, e esse diretorio e do projeto, nao do teste.
        assert markdown.count('class="dl-card"') >= 3
        for rotulo in ("Status da Armadilha", "Tempo de Resposta", "Protecoes Criadas"):
            assert rotulo in markdown


# ----------------------------------------------------------------------
# 5. Tema visual (src/ui)
# ----------------------------------------------------------------------
class TestTemaVisual:
    def test_css_traz_as_fontes_e_a_paleta(self) -> None:
        from src.ui.styles import css_completo

        css = css_completo()
        assert css.startswith("<style>") and css.endswith("</style>")
        assert "Inter" in css and "JetBrains+Mono" in css
        for cor in ("#0B0F17", "#1E293B", "#334155", "#06B6D4", "#10B981", "#EF4444"):
            assert cor in css

    def test_css_define_o_led_pulsante(self) -> None:
        from src.ui.styles import css_completo

        css = css_completo()
        assert "@keyframes dl-pulse" in css
        assert ".dl-status.on .dl-led" in css
        # Acessibilidade: quem desativa animacoes no sistema nao deve ver o pulso.
        assert "prefers-reduced-motion" in css

    def test_css_define_glassmorphism_e_hover(self) -> None:
        from src.ui.styles import css_completo

        css = css_completo()
        assert "backdrop-filter" in css
        assert ".dl-card:hover" in css
        assert "border-radius: 12px" in css

    def test_icone_devolve_svg_valido(self) -> None:
        from src.ui import components as ui

        svg = ui.icone("escudo", "#06B6D4", 20)
        assert svg.startswith("<svg") and svg.endswith("</svg>")
        assert 'stroke="#06B6D4"' in svg and 'width="20"' in svg

    def test_icone_desconhecido_nao_quebra(self) -> None:
        from src.ui import components as ui

        assert ui.icone("nao_existe").startswith("<svg")

    @pytest.mark.parametrize(
        "ativo,alerta,esperado",
        [(True, False, "SISTEMA EM OPERACAO"),
         (False, False, "SISTEMA PAUSADO"),
         (True, True, "AMEACA DETECTADA")],
    )
    def test_topbar_reflete_o_estado(self, ativo: bool, alerta: bool, esperado: str) -> None:
        from src.ui import components as ui

        html = ui.topbar(ativo=ativo, em_alerta=alerta)
        assert esperado in html
        assert "DECEPTION LOOP" in html
        assert "Enterprise SOAR v1.0" in html

    def test_topbar_ativa_a_classe_do_led(self) -> None:
        from src.ui import components as ui

        assert 'class="dl-status on"' in ui.topbar(True, False)
        assert 'class="dl-status off"' in ui.topbar(False, False)
        assert "alerta" in ui.topbar(True, True)

    def test_card_metrica_monta_rotulo_valor_e_nota(self) -> None:
        from src.ui import components as ui

        html = ui.card_metrica("STATUS", "PROTEGIDO", "tudo certo", "verde", "escudo_ok")
        assert "STATUS" in html and "PROTEGIDO" in html and "tudo certo" in html
        assert "--dl-acento:#10B981" in html
        assert "<svg" in html

    @pytest.mark.parametrize("etapa", [0, 1, 2, 3])
    def test_stepper_marca_os_passos_certos(self, etapa: int) -> None:
        from src.ui import components as ui

        html = ui.stepper(etapa)
        assert html.count("dl-passo ") + html.count('dl-passo"') >= 3
        assert html.count("dl-passo feito") == etapa
        assert html.count("dl-passo atual") == (1 if etapa < 3 else 0)

    def test_stepper_traz_os_tres_titulos(self) -> None:
        from src.ui import components as ui

        html = ui.stepper(0)
        for titulo in ("Deteccao (Isca)", "Analise em Tempo Real", "Imunizacao Automatica"):
            assert titulo in html
        assert html.count("dl-conector") == 2

    def test_stepper_acende_os_conectores_concluidos(self) -> None:
        from src.ui import components as ui

        assert ui.stepper(0).count("dl-conector ativo") == 0
        assert ui.stepper(3).count("dl-conector ativo") == 2

    def test_terminal_monta_as_linhas(self) -> None:
        from src.ui import components as ui

        html = ui.terminal("TESTE", [("10:00:00", "modulo", "mensagem", "ok")])
        assert "TESTE" in html and "10:00:00" in html
        assert "modulo" in html and "mensagem" in html
        assert "dl-term-msg ok" in html

    def test_terminal_com_cursor(self) -> None:
        from src.ui import components as ui

        assert "dl-cursor" in ui.terminal("X", [], cursor=True)
        assert "dl-cursor" not in ui.terminal("X", [], cursor=False)

    def test_caixa_monitor_muda_com_o_estado(self) -> None:
        from src.ui import components as ui

        assert "dl-monitor on" in ui.caixa_monitor(True)
        assert "Protecao ativa" in ui.caixa_monitor(True)
        assert "dl-monitor on" not in ui.caixa_monitor(False)


# ----------------------------------------------------------------------
# 6. Design System Lab / motor de temas
# ----------------------------------------------------------------------
class TestMotorDeTemas:
    @pytest.fixture(autouse=True)
    def _restaura_paleta(self):
        from src.ui import components as ui

        yield
        ui.reset_paleta()

    def test_catalogo_do_lab(self) -> None:
        """Cinco presets (quatro concretos + manual), quatro cards, tres layouts."""
        from src.ui import theme_engine as te

        assert len(te.PRESETS) == 5
        assert te.PRESET_CUSTOMIZADO in te.PRESETS
        assert te.PRESETS[te.PRESET_CUSTOMIZADO] is None
        assert len(te.FUNDOS) == 3
        assert len(te.ACENTOS) == 4
        assert len(te.FONTES) == 3
        assert len(te.ESTILOS_CARD) == 4
        assert len(te.ESTILOS_BOTAO) == 3
        assert len(te.LAYOUTS) == 3

    def test_todo_preset_concreto_referencia_opcoes_validas(self) -> None:
        """Um nome errado num preset so apareceria como visual silenciosamente errado."""
        from src.ui import theme_engine as te

        for nome, cfg in te.PRESETS.items():
            if cfg is None:
                continue
            assert cfg["fundo"] in te.FUNDOS, nome
            assert cfg["accent"] in te.ACENTOS, nome
            assert cfg["fonte"] in te.FONTES, nome
            assert cfg["card"] in te.ESTILOS_CARD, nome
            assert cfg["layout"] in te.LAYOUTS, nome
            assert cfg["botao"] in te.ESTILOS_BOTAO, nome

    def test_todo_fundo_tem_todos_os_tokens(self) -> None:
        from src.ui import theme_engine as te

        esperados = set(te.FUNDOS[te.FUNDO_PADRAO])
        for nome, fundo in te.FUNDOS.items():
            assert set(fundo) == esperados, f"{nome} diverge nos tokens"
            assert isinstance(fundo["escuro"], bool)

    def test_cores_sao_hex_validos(self) -> None:
        import re

        from src.ui import theme_engine as te

        hexa = re.compile(r"^#[0-9A-Fa-f]{6}$")
        for nome, fundo in te.FUNDOS.items():
            for chave in ("fundo", "card", "borda", "texto", "esmeralda", "carmim"):
                assert hexa.match(fundo[chave]), f"{nome}.{chave} = {fundo[chave]}"
        for nome, cor in te.ACENTOS.items():
            assert hexa.match(cor), f"{nome} = {cor}"

    def test_resolver_config_sempre_devolve_paleta_completa(self) -> None:
        from src.ui import theme_engine as te

        for preset in te.PRESETS:
            cfg = te.resolver_config(preset=preset)
            for chave in ("fundo", "card", "borda", "texto", "accent", "ciano", "brilho"):
                assert chave in cfg["tokens"], f"{preset} sem {chave}"
            assert cfg["layout"] in te.LAYOUTS

    def test_preset_manda_sobre_as_escolhas_granulares(self) -> None:
        """Com um preset concreto, os seletores individuais sao ignorados."""
        from src.ui import theme_engine as te

        cfg = te.resolver_config(
            preset="Matrix / Terminal (Cyberpunk)",
            fundo="Fundo Claro Empresarial", accent="Amarelo Alerta",
            card="Neumorphism", layout="Grid Compacto de Cards",
        )
        assert cfg["fundo"] == "Fundo Cyber Neon"
        assert cfg["card"] == "Neon Glow"
        assert cfg["layout"] == "Vertical Timeline"
        assert cfg["tokens"]["accent"] == "#00FF66"

    def test_modo_customizado_respeita_as_escolhas(self) -> None:
        from src.ui import theme_engine as te

        cfg = te.resolver_config(
            preset=te.PRESET_CUSTOMIZADO,
            fundo="Fundo Claro Empresarial", accent="Roxo Tech",
            fonte="Geometrica", card="Neumorphism",
            layout="Grid Compacto de Cards", botao="Outline Minimalista",
        )
        assert cfg["tokens"]["accent"] == "#8B5CF6"
        assert cfg["tokens"]["escuro"] is False
        assert cfg["card"] == "Neumorphism"
        assert cfg["botao"] == "Outline Minimalista"

    def test_todo_preset_gera_css_balanceado(self) -> None:
        from src.ui import theme_engine as te

        for preset in te.PRESETS:
            css = te.css_dinamico(te.resolver_config(preset=preset))
            assert ":root" in css and "--dl-fundo:" in css, preset
            assert css.count("{") == css.count("}"), f"{preset}: chaves desbalanceadas"
            assert "fonts.googleapis.com" in css, preset

    def test_matrix_usa_verde_fosforo(self) -> None:
        from src.ui import theme_engine as te

        cfg = te.resolver_config(preset="Matrix / Terminal (Cyberpunk)")
        css = te.css_dinamico(cfg)
        assert cfg["tokens"]["accent"] == "#00FF66"
        assert cfg["tokens"]["fundo"] == "#050505"
        assert "#06B6D4" not in css  # nenhum resquicio do ciano padrao
        assert cfg["texto_mono"] is True
        assert "Fira+Code" in css

    def test_vercel_e_claro_e_de_alto_contraste(self) -> None:
        from src.ui import theme_engine as te

        cfg = te.resolver_config(preset="Vercel / Next.js (Minimalist Light)")
        assert cfg["tokens"]["escuro"] is False
        assert cfg["tokens"]["accent"] == "#0A0A0A"
        css = te.css_dinamico(cfg)
        assert 'data-testid="stSidebar"' in css  # ajustes de tema claro presentes

    def test_datadog_usa_navy_com_roxo(self) -> None:
        from src.ui import theme_engine as te

        t = te.resolver_config(preset="Datadog / Cloudflare (Midnight Navy)")["tokens"]
        assert t["fundo"] == "#0D1117"
        assert t["accent"] == "#8B5CF6"

    def test_icones_material_ficam_fora_da_troca_de_fonte(self) -> None:
        """Os icones do Streamlit sao <span> com ligadura da fonte Material.

        Aplicar a fonte de texto neles faz o nome do icone
        ("keyboard_arrow_down") vazar como texto por cima do rotulo. Todo
        seletor que troque a familia de <span> precisa excluir esses icones.
        """
        import re

        from src.ui import theme_engine as te

        for preset in te.PRESETS:
            css = te.css_dinamico(te.resolver_config(preset=preset))
            for linha in css.splitlines():
                if "span" in linha and "stIconMaterial" not in linha:
                    # Um seletor de span so passa se nao for uma regra de fonte.
                    bloco = css[css.index(linha):css.index(linha) + 260]
                    assert not re.search(r"font-family", bloco.split("}")[0]), (
                        f"{preset}: seletor de span troca a fonte sem excluir "
                        f"os icones -> {linha.strip()}"
                    )

    def test_estilos_de_card_sao_distintos(self) -> None:
        from src.ui import theme_engine as te

        gerados = {}
        for estilo in te.ESTILOS_CARD:
            cfg = te.resolver_config(preset=te.PRESET_CUSTOMIZADO, card=estilo)
            gerados[estilo] = te.css_dinamico(cfg)

        assert "blur(10px)" in gerados["Glassmorphism"]
        assert "backdrop-filter: none" in gerados["Flat Minimal"]
        assert "@keyframes dl-neon" in gerados["Neon Glow"]
        assert "--dl-neu-esc" in gerados["Neumorphism"] and "inset" in gerados["Neumorphism"]
        assert len(set(gerados.values())) == 4

    def test_neon_glow_respeita_reducao_de_movimento(self) -> None:
        from src.ui import theme_engine as te

        css = te.css_dinamico(te.resolver_config(preset=te.PRESET_CUSTOMIZADO, card="Neon Glow"))
        assert "prefers-reduced-motion" in css

    def test_estilos_de_botao_sao_distintos(self) -> None:
        from src.ui import theme_engine as te

        gerados = {}
        for estilo in te.ESTILOS_BOTAO:
            cfg = te.resolver_config(preset=te.PRESET_CUSTOMIZADO, botao=estilo)
            gerados[estilo] = te.css_dinamico(cfg)

        assert "linear-gradient" in gerados["CTA Neon"]
        assert "background: transparent" in gerados["Outline Minimalista"]
        assert "var(--dl-mono)" in gerados["Console/Terminal"]
        assert len(set(gerados.values())) == 3

    def test_contraste_do_texto_do_botao(self) -> None:
        """Accent escuro pede texto claro; accent claro pede texto escuro."""
        from src.ui import theme_engine as te

        assert te._escuro("#0A0A0A") is True
        assert te._escuro("#F59E0B") is False
        claro = te.css_dinamico(
            te.resolver_config(preset=te.PRESET_CUSTOMIZADO, accent="Amarelo Alerta")
        )
        escuro = te.css_dinamico(preset_vercel := te.resolver_config(
            preset="Vercel / Next.js (Minimalist Light)"))
        assert "#04121A" in claro
        assert "#FFFFFF" in escuro
        assert preset_vercel["tokens"]["accent"] == "#0A0A0A"

    @pytest.mark.parametrize(
        "fonte,marca",
        [("Moderna / Tech", "JetBrains+Mono"),
         ("Geometrica", "Space+Mono"),
         ("Minimalista", "Fira+Code")],
    )
    def test_cada_fonte_importa_a_familia_certa(self, fonte: str, marca: str) -> None:
        from src.ui import theme_engine as te

        css = te.css_dinamico(te.resolver_config(preset=te.PRESET_CUSTOMIZADO, fonte=fonte))
        assert marca in css

    def test_paleta_ativa_recolore_os_componentes(self) -> None:
        """Trocar de tema precisa mudar tambem os SVGs montados em Python."""
        from src.ui import components as ui
        from src.ui import theme_engine as te

        ui.set_paleta(te.tokens("Matrix / Terminal (Cyberpunk)"))
        html = ui.card_metrica("X", "1", "nota", "ciano", "escudo")
        assert "#00FF66" in html
        assert "#06B6D4" not in html

        ui.reset_paleta()
        assert "#06B6D4" in ui.card_metrica("X", "1", "nota", "ciano", "escudo")

    def test_os_tres_layouts_preservam_os_textos(self) -> None:
        """Trocar de layout muda a forma, nunca o conteudo."""
        from src.ui import components as ui
        from src.ui import theme_engine as te

        marcador = {
            "Stepper Horizontal Conectado": "dl-stepper",
            "Vertical Timeline": "dl-timeline",
            "Grid Compacto de Cards": "dl-grid",
        }
        for layout in te.LAYOUTS:
            html = ui.fluxo(2, layout)
            assert marcador[layout] in html, layout
            for titulo in ("Deteccao (Isca)", "Analise em Tempo Real", "Imunizacao Automatica"):
                assert titulo in html, f"{layout} perdeu '{titulo}'"

    @pytest.mark.parametrize("etapa", [0, 1, 2, 3])
    def test_grid_marca_os_mesmos_passos(self, etapa: int) -> None:
        from src.ui import components as ui

        html = ui.grid_compacto(etapa)
        assert html.count("dl-grid-card feito") == etapa
        assert html.count("dl-grid-card atual") == (1 if etapa < 3 else 0)

    @pytest.mark.parametrize("etapa", [0, 1, 2, 3])
    def test_timeline_marca_os_mesmos_passos(self, etapa: int) -> None:
        from src.ui import components as ui

        html = ui.timeline_vertical(etapa)
        assert html.count("dl-tl-item feito") == etapa
        assert html.count("dl-tl-item atual") == (1 if etapa < 3 else 0)

    def test_layout_desconhecido_cai_no_horizontal(self) -> None:
        from src.ui import components as ui

        assert "dl-stepper" in ui.fluxo(0, "Layout Inexistente")

    def test_opcao_invalida_nao_quebra(self) -> None:
        from src.ui import theme_engine as te

        cfg = te.resolver_config(
            preset="Preset Fantasma", fundo="Fundo X", accent="Cor Y",
            fonte="Fonte Z", card="Card W", botao="Botao V",
        )
        css = te.css_dinamico(cfg)
        assert ":root" in css
        assert te.FUNDOS[te.FUNDO_PADRAO]["fundo"] in css


class TestDesignStudioNaInterface:
    @pytest.fixture(autouse=True)
    def _limpa_cache(self):
        import streamlit as st

        from src.ui import components as ui

        st.cache_resource.clear()
        yield
        st.cache_resource.clear()
        ui.reset_paleta()

    def _abrir(self):
        from streamlit.testing.v1 import AppTest

        teste = AppTest.from_file(str(APP_PATH), default_timeout=60)
        teste.run()
        return teste

    def test_seletor_de_preset_aparece(self) -> None:
        teste = self._abrir()
        chaves = {s.key for s in teste.selectbox}
        assert "ds_preset" in chaves

    def test_abre_no_preset_padrao(self) -> None:
        from src.ui import theme_engine as te

        teste = self._abrir()
        assert teste.selectbox(key="ds_preset").value == te.PRESET_PADRAO

    def test_controles_granulares_ficam_ocultos_com_preset(self) -> None:
        """Só o modo Customizado libera os seletores individuais."""
        teste = self._abrir()
        chaves = {s.key for s in teste.selectbox} | {r.key for r in teste.radio}
        assert "ds_fundo" not in chaves
        assert "ds_card" not in chaves

    def test_modo_customizado_revela_todos_os_controles(self) -> None:
        from src.ui import theme_engine as te

        teste = self._abrir()
        teste.selectbox(key="ds_preset").set_value(te.PRESET_CUSTOMIZADO).run()
        assert not teste.exception, [str(e) for e in teste.exception]
        chaves = {s.key for s in teste.selectbox} | {r.key for r in teste.radio}
        assert {"ds_fundo", "ds_accent", "ds_fonte", "ds_card", "ds_botao", "ds_layout"} <= chaves

    def test_todo_preset_abre_sem_excecao(self) -> None:
        from src.ui import theme_engine as te

        for preset in te.PRESETS:
            teste = self._abrir()
            teste.selectbox(key="ds_preset").set_value(preset).run()
            assert not teste.exception, f"{preset}: {teste.exception}"

    def test_preset_matrix_recolore_o_painel(self) -> None:
        teste = self._abrir()
        teste.selectbox(key="ds_preset").set_value("Matrix / Terminal (Cyberpunk)").run()
        markdown = " ".join(m.value for m in teste.markdown)
        assert "#00FF66" in markdown

    def test_preset_vercel_usa_grade_compacta(self) -> None:
        teste = self._abrir()
        teste.selectbox(key="ds_preset").set_value("Vercel / Next.js (Minimalist Light)").run()
        markdown = " ".join(m.value for m in teste.markdown)
        assert "dl-grid" in markdown
        assert "Imunizacao Automatica" in markdown

    def test_customizado_troca_layout_e_card(self) -> None:
        from src.ui import theme_engine as te

        teste = self._abrir()
        teste.selectbox(key="ds_preset").set_value(te.PRESET_CUSTOMIZADO).run()
        teste.radio(key="ds_layout").set_value("Vertical Timeline").run()
        teste.radio(key="ds_card").set_value("Neon Glow").run()
        assert not teste.exception, [str(e) for e in teste.exception]
        markdown = " ".join(m.value for m in teste.markdown)
        assert "dl-timeline" in markdown
        assert "@keyframes dl-neon" in markdown

    def test_botao_de_simulacao_sobrevive_ao_redesign(self) -> None:
        """A logica da armadilha nao pode ser afetada pelo Design System Lab."""
        teste = self._abrir()
        teste.selectbox(key="ds_preset").set_value(
            "Vercel / Next.js (Minimalist Light)"
        ).run()
        simular = [b for b in teste.button if "Simular" in b.label]
        assert simular and simular[0].disabled is True
        assert painel.obter_estado().ativo is False

    def test_abas_intactas_em_todos_os_presets(self) -> None:
        """O redesign nao pode mexer nos rotulos que a navegacao usa."""
        from src.ui import theme_engine as te

        for preset in te.PRESETS:
            teste = self._abrir()
            teste.selectbox(key="ds_preset").set_value(preset).run()
            rotulos = " ".join(t.label for t in teste.tabs)
            for esperado in ("Painel Principal", "Linha do Tempo", "Protecoes", "Como Funciona"):
                assert esperado in rotulos, f"{preset} perdeu a aba {esperado}"


# ----------------------------------------------------------------------
# 7. Inicializador (run_app.py)
# ----------------------------------------------------------------------
class TestInicializador:
    def test_porta_padrao(self) -> None:
        import run_app

        assert run_app._porta_escolhida([]) == "8501"

    @pytest.mark.parametrize(
        "extras",
        [["--server.port", "8600"], ["--server.port=8600"],
         ["--server.headless", "true", "--server.port", "8600"]],
    )
    def test_le_a_porta_da_linha_de_comando(self, extras: list[str]) -> None:
        """O banner precisa anunciar a porta real, nao a padrao."""
        import run_app

        assert run_app._porta_escolhida(extras) == "8600"

    def test_encontra_interpretador_com_as_dependencias(self) -> None:
        import run_app

        interpretador, diagnostico = run_app.escolher_interpretador()
        assert interpretador is not None, diagnostico
        assert diagnostico[str(interpretador)] == []

    def test_venv_do_projeto_esta_entre_os_candidatos(self) -> None:
        """Quem roda sem ativar o venv cai no Python do sistema; o launcher
        precisa ter o interpretador do venv na lista para corrigir isso."""
        import run_app

        candidatos = [str(c).lower() for c in run_app._candidatos_de_interpretador()]
        assert any("venv" in c and "scripts" in c or "venv" in c and "bin" in c
                   for c in candidatos)

    def test_interpretador_inexistente_e_reportado(self, tmp_path: Path) -> None:
        import run_app

        assert run_app.dependencias_faltando(tmp_path / "nao_existe.exe") is None

    def _config_ativo(self) -> list[str]:
        config = PROJECT_ROOT / ".streamlit" / "config.toml"
        assert config.is_file()
        return [
            ln.strip()
            for ln in config.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]

    def test_config_nao_amarra_endereco_nem_porta(self) -> None:
        """O config.toml tambem e lido pelo Streamlit Community Cloud.

        Fixar server.address la deixaria o app inacessivel pelo proxy da
        plataforma, e server.port conflitaria com a porta atribuida.
        """
        ativas = self._config_ativo()
        for proibida in ("address", "port", "serverAddress", "serverPort"):
            assert not any(ln.startswith(proibida) for ln in ativas), (
                f"'{proibida}' fixado no config.toml quebra o deploy na nuvem"
            )

    def test_config_e_headless_para_servidor(self) -> None:
        """Em ambiente sem display nao ha navegador para abrir."""
        assert "headless = true" in self._config_ativo()

    def test_run_app_restringe_a_rede_localmente(self) -> None:
        """A protecao de rede saiu do config e passou para o lancador.

        Sem isso, tirar o endereco do config.toml teria exposto o painel na
        rede local em toda execucao.
        """
        import run_app

        padroes = run_app._padroes_locais([])
        assert "--server.address" in padroes
        assert "127.0.0.1" in padroes
        assert "--server.headless" in padroes
        assert "false" in padroes

    @pytest.mark.parametrize(
        "extras,ausente",
        [(["--server.address", "0.0.0.0"], "--server.address"),
         (["--server.headless", "true"], "--server.headless")],
    )
    def test_run_app_respeita_flags_do_chamador(
        self, extras: list[str], ausente: str
    ) -> None:
        """Quem passa a flag na mao manda; o padrao nao pode duplicar."""
        import run_app

        assert ausente not in run_app._padroes_locais(extras)

    def test_requirements_de_execucao_sem_ferramenta_de_teste(self) -> None:
        """Vercel instala apenas o motor; painel e CLI continuam instalaveis localmente."""
        req = (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8")
        pacotes = [
            ln.strip() for ln in req.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        assert {p.split("==")[0] for p in pacotes} == {"jinja2", "yara-python"}
        assert all("==" in p for p in pacotes)
        local = (PROJECT_ROOT / "requirements-local.txt").read_text(encoding="utf-8")
        assert "-r requirements.txt" in local
        assert all(p in local.splitlines() for p in ("streamlit", "watchdog", "rich"))

        dev = (PROJECT_ROOT / "requirements-dev.txt").read_text(encoding="utf-8")
        assert "pytest" in dev and "playwright" in dev

    def test_packages_txt_so_tem_nomes_de_pacote(self) -> None:
        """O Streamlit Cloud passa CADA linha do packages.txt ao apt-get.

        Diferente do requirements.txt, aqui nao existe sintaxe de comentario:
        uma linha iniciada por '#' vira uma tentativa de instalar um pacote
        chamado '#', o apt sai com codigo diferente de zero e o deploy inteiro
        falha antes de o app subir. Aconteceu de verdade.
        """
        import re

        arquivo = PROJECT_ROOT / "packages.txt"
        if not arquivo.is_file():
            pytest.skip("projeto sem dependencias de sistema")

        valido = re.compile(r"^[a-z0-9][a-z0-9+._-]*$")
        for numero, linha in enumerate(
            arquivo.read_text(encoding="utf-8").splitlines(), 1
        ):
            if not linha.strip():
                continue
            assert linha == linha.strip(), f"linha {numero}: espacos nas bordas"
            assert valido.match(linha), (
                f"linha {numero}: {linha!r} nao e um nome de pacote apt valido. "
                "packages.txt nao aceita comentarios nem texto livre."
            )

        pacotes = [
            ln for ln in arquivo.read_text(encoding="utf-8").splitlines() if ln.strip()
        ]
        # libssl-dev e o que faz o yara-python compilar com o modulo hash.
        assert "libssl-dev" in pacotes

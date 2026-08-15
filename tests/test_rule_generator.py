"""Testes do gerador de regras: YARA, firewall e tratamento de erros."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
import yara

from src.bait.models import EVENT_CREATED, EVENT_MODIFIED, EventIoC
from src.engine.rule_generator import (
    PLATFORM_EXTENSIONS,
    EmptyFileError,
    RuleGenerationError,
    RuleGenerator,
    TemplateRenderError,
    YaraValidationError,
    escape_yara_string,
    sanitize_identifier,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REAL_TEMPLATES = PROJECT_ROOT / "src" / "templates"

CONTEUDO_ISCA = b"usuario = adm_financeiro\nsenha = Tr0v40_D3_M3l#2026\n"


@pytest.fixture
def ioc() -> EventIoC:
    """IoC representando a exfiltracao da isca."""
    return EventIoC(
        file_path=r"D:\Projetos\Nova pasta\honeypot\senhas_confidenciais.txt",
        file_name="senhas_confidenciais.txt",
        sha256=hashlib.sha256(CONTEUDO_ISCA).hexdigest(),
        file_size=len(CONTEUDO_ISCA),
        timestamp="2026-08-14T17:48:10-03:00",
        source_ip="192.168.1.100",
        event_type=EVENT_MODIFIED,
    )


@pytest.fixture
def gerador(tmp_path: Path) -> RuleGenerator:
    """Gerador usando os templates reais do projeto e saida isolada."""
    return RuleGenerator(REAL_TEMPLATES, tmp_path / "rules")


@pytest.fixture
def arquivo_isca(tmp_path: Path) -> Path:
    """Arquivo em disco cujo conteudo casa com o SHA256 do IoC."""
    alvo = tmp_path / "copia_exfiltrada.bin"
    alvo.write_bytes(CONTEUDO_ISCA)
    return alvo


# ----------------------------------------------------------------------
# 1. Renderizacao e validacao da regra YARA
# ----------------------------------------------------------------------
class TestYaraRule:
    def test_renderiza_com_dados_do_ioc(self, gerador: RuleGenerator, ioc: EventIoC) -> None:
        codigo = gerador.render_yara_source(ioc)
        assert f"rule DL_Bait_{ioc.sha256[:10]}" in codigo
        assert ioc.sha256 in codigo
        assert "senhas_confidenciais.txt" in codigo
        assert f"file_size   = {ioc.file_size}" in codigo
        assert "2026-08-14T17:48:10-03:00" in codigo
        assert 'source_ip   = "192.168.1.100"' in codigo

    def test_regra_gerada_compila_no_yara(self, gerador: RuleGenerator, ioc: EventIoC) -> None:
        """O criterio central: yara.compile() aceita o que produzimos."""
        codigo = gerador.render_yara_source(ioc)
        regras = yara.compile(source=codigo)
        assert regras is not None

    def test_arquivo_comeca_pelo_import_sem_linha_em_branco(
        self, gerador: RuleGenerator, ioc: EventIoC
    ) -> None:
        """Artefato gerado nao deve abrir com linha vazia."""
        codigo = gerador.render_yara_source(ioc)
        assert codigo.startswith('import "hash"\n')
        assert codigo.rstrip().endswith("}")

    def test_regra_detecta_o_arquivo_real(
        self, gerador: RuleGenerator, ioc: EventIoC, arquivo_isca: Path
    ) -> None:
        """Nao basta compilar: a regra precisa casar com o arquivo do IoC."""
        regras = yara.compile(source=gerador.render_yara_source(ioc))
        matches = regras.match(str(arquivo_isca))
        assert len(matches) == 1
        assert matches[0].rule == f"DL_Bait_{ioc.sha256[:10]}"

    def test_regra_nao_casa_com_arquivo_diferente(
        self, gerador: RuleGenerator, ioc: EventIoC, tmp_path: Path
    ) -> None:
        """Sem falso positivo em arquivo de outro conteudo."""
        outro = tmp_path / "inocente.txt"
        outro.write_bytes(b"conteudo totalmente diferente e inofensivo")
        regras = yara.compile(source=gerador.render_yara_source(ioc))
        assert regras.match(str(outro)) == []

    def test_salva_no_caminho_esperado(self, gerador: RuleGenerator, ioc: EventIoC) -> None:
        caminho = Path(gerador.generate_yara_rule(ioc))
        assert caminho.name == f"yara_{ioc.sha256[:10]}.yar"
        assert caminho.parent == gerador.rules_dir
        assert caminho.is_file()

    def test_arquivo_salvo_compila_do_disco(
        self, gerador: RuleGenerator, ioc: EventIoC
    ) -> None:
        """Le de volta o .yar gravado e compila via filepath."""
        caminho = gerador.generate_yara_rule(ioc)
        assert yara.compile(filepath=caminho) is not None

    def test_arquivo_vazio_e_rejeitado(self, gerador: RuleGenerator, tmp_path: Path) -> None:
        """Regra com 'filesize == 0' casaria com todo arquivo vazio do parque.

        Cenario real: o Windows cria o arquivo antes de gravar o conteudo, e o
        watchdog observa esse estado transitorio de 0 byte.
        """
        vazio = EventIoC(
            file_path="/tmp/vazio.txt", file_name="vazio.txt",
            sha256=hashlib.sha256(b"").hexdigest(),  # e3b0c44298fc1c...
            file_size=0, event_type=EVENT_CREATED,
        )
        with pytest.raises(EmptyFileError, match="falso positivo"):
            gerador.generate_yara_rule(vazio)
        assert list(gerador.rules_dir.iterdir()) == []

    def test_hash_disponivel_reflete_o_build(self) -> None:
        """A deteccao precisa bater com o que o YARA realmente aceita."""
        from src.engine.rule_generator import hash_disponivel

        detectado = hash_disponivel()
        try:
            yara.compile(
                source='import "hash" rule p { condition: '
                       'hash.sha256(0, filesize) == "00" }'
            )
            real = True
        except Exception:
            real = False
        assert detectado is real

    def test_sha256_invalido_e_rejeitado(self, gerador: RuleGenerator) -> None:
        ruim = EventIoC(
            file_path="/tmp/x", file_name="x", sha256="nao_e_um_hash",
            file_size=10, event_type=EVENT_CREATED,
        )
        with pytest.raises(RuleGenerationError, match="SHA256 invalido"):
            gerador.render_yara_source(ruim)


# ----------------------------------------------------------------------
# 1b. Build do YARA sem OpenSSL (caso real do Streamlit Cloud / Linux)
# ----------------------------------------------------------------------
class TestSemModuloHash:
    """Simula o build em que hash.sha256 nao existe.

    Aconteceu de verdade no deploy: em Linux o yara-python e compilado do
    codigo-fonte e, sem libssl-dev, o modulo "hash" sai sem os campos de
    criptografia. A regra falhava com: invalid field name "sha256".
    """

    @pytest.fixture
    def sem_hash(self, monkeypatch: pytest.MonkeyPatch):
        from src.engine import rule_generator as rg

        monkeypatch.setattr(rg, "hash_disponivel", lambda: False)
        return rg

    def test_gera_regra_sem_hash(
        self, sem_hash, gerador: RuleGenerator, ioc: EventIoC
    ) -> None:
        ioc.header_hex = " ".join(f"{b:02X}" for b in CONTEUDO_ISCA[:32])
        codigo = gerador.render_yara_source(ioc)

        assert 'import "hash"' not in codigo
        assert "hash.sha256" not in codigo
        assert "$inicio at 0" in codigo
        assert f"filesize == {ioc.file_size}" in codigo
        assert yara.compile(source=codigo) is not None

    def test_regra_sem_hash_casa_com_o_arquivo(
        self, sem_hash, gerador: RuleGenerator, ioc: EventIoC, arquivo_isca: Path
    ) -> None:
        """O criterio alternativo precisa detectar o arquivo de verdade."""
        ioc.header_hex = " ".join(f"{b:02X}" for b in CONTEUDO_ISCA[:32])
        regras = yara.compile(source=gerador.render_yara_source(ioc))
        assert len(regras.match(str(arquivo_isca))) == 1

    def test_regra_sem_hash_nao_casa_com_arquivo_alheio(
        self, sem_hash, gerador: RuleGenerator, ioc: EventIoC, tmp_path: Path
    ) -> None:
        ioc.header_hex = " ".join(f"{b:02X}" for b in CONTEUDO_ISCA[:32])
        outro = tmp_path / "inocente.bin"
        outro.write_bytes(b"conteudo totalmente diferente com outro tamanho!!")
        regras = yara.compile(source=gerador.render_yara_source(ioc))
        assert regras.match(str(outro)) == []

    def test_o_hash_continua_no_meta_para_rastreio(
        self, sem_hash, gerador: RuleGenerator, ioc: EventIoC
    ) -> None:
        """Mesmo sem usa-lo na condicao, o SHA256 e informacao util."""
        ioc.header_hex = "4D 5A"
        assert ioc.sha256 in gerador.render_yara_source(ioc)

    def test_sem_hash_e_sem_cabecalho_falha_alto(
        self, sem_hash, gerador: RuleGenerator, ioc: EventIoC
    ) -> None:
        """Regra so de tamanho casaria com arquivos alheios: melhor falhar."""
        ioc.header_hex = ""
        with pytest.raises(RuleGenerationError, match="Sem criterio de conteudo"):
            gerador.render_yara_source(ioc)


# ----------------------------------------------------------------------
# 1c. IoC de origem externa (feed de inteligencia, relatorio)
# ----------------------------------------------------------------------
SHA256_EXT = hashlib.sha256(CONTEUDO_ISCA).hexdigest()
SHA1_EXT = hashlib.sha1(CONTEUDO_ISCA).hexdigest()
MD5_EXT = hashlib.md5(CONTEUDO_ISCA).hexdigest()


class TestHashExterno:
    """Gerar regra a partir de hash que a ferramenta nunca viu."""

    @pytest.mark.parametrize(
        "valor,algo",
        [(SHA256_EXT, "sha256"), (SHA1_EXT, "sha1"), (MD5_EXT, "md5")],
    )
    def test_infere_o_algoritmo_pelo_comprimento(
        self, gerador: RuleGenerator, valor: str, algo: str
    ) -> None:
        """Feeds misturam md5, sha1 e sha256 na mesma lista."""
        codigo = gerador.render_yara_de_hash(valor, tamanho=len(CONTEUDO_ISCA))
        assert f"hash.{algo}(0, filesize)" in codigo
        assert yara.compile(source=codigo) is not None

    def test_com_tamanho_a_regra_casa_com_o_arquivo(
        self, gerador: RuleGenerator, arquivo_isca: Path
    ) -> None:
        codigo = gerador.render_yara_de_hash(SHA256_EXT, tamanho=len(CONTEUDO_ISCA))
        regras = yara.compile(source=codigo)
        assert len(regras.match(str(arquivo_isca))) == 1

    def test_sem_tamanho_a_regra_continua_correta(
        self, gerador: RuleGenerator, arquivo_isca: Path
    ) -> None:
        """Feeds costumam trazer so o hash; a regra fica mais lenta, nao errada."""
        codigo = gerador.render_yara_de_hash(SHA256_EXT)
        assert "filesize ==" not in codigo
        regras = yara.compile(source=codigo)
        assert len(regras.match(str(arquivo_isca))) == 1

    def test_sem_falso_positivo(
        self, gerador: RuleGenerator, tmp_path: Path
    ) -> None:
        outro = tmp_path / "inocente.bin"
        outro.write_bytes(b"conteudo sem nenhuma relacao com a amostra do feed")
        regras = yara.compile(source=gerador.render_yara_de_hash(SHA256_EXT))
        assert regras.match(str(outro)) == []

    def test_o_hash_aparece_na_regra_em_qualquer_algoritmo(
        self, gerador: RuleGenerator
    ) -> None:
        """MD5 e SHA1 nao cabem no campo sha256 do meta; vao na descricao."""
        for valor in (SHA256_EXT, SHA1_EXT, MD5_EXT):
            assert valor in gerador.render_yara_de_hash(valor)

    @pytest.mark.parametrize(
        "ruim", ["nao_e_hash", "abc", "", "zz" * 32, SHA256_EXT[:-1]]
    )
    def test_hash_malformado_e_rejeitado(
        self, gerador: RuleGenerator, ruim: str
    ) -> None:
        with pytest.raises(RuleGenerationError, match="Hash invalido"):
            gerador.render_yara_de_hash(ruim)

    def test_tamanho_negativo_e_rejeitado(self, gerador: RuleGenerator) -> None:
        with pytest.raises(RuleGenerationError, match="Tamanho invalido"):
            gerador.render_yara_de_hash(SHA256_EXT, tamanho=-1)

    def test_nome_do_arquivo_distingue_de_regra_de_isca(
        self, gerador: RuleGenerator
    ) -> None:
        caminho = Path(gerador.gerar_regra_de_hash(SHA256_EXT, len(CONTEUDO_ISCA)))
        assert caminho.name == f"yara_ioc_{SHA256_EXT[:10]}.yar"
        assert "DL_IoC_" in caminho.read_text(encoding="utf-8")

    def test_sem_modulo_hash_falha_com_explicacao(
        self, gerador: RuleGenerator, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Sem o arquivo em maos nao ha criterio alternativo possivel."""
        from src.engine import rule_generator as rg

        monkeypatch.setattr(rg, "hash_disponivel", lambda: False)
        with pytest.raises(RuleGenerationError, match="libssl-dev"):
            gerador.render_yara_de_hash(SHA256_EXT, tamanho=10)


class TestListaDeIoCs:
    def test_le_hash_tamanho_e_nome(self, tmp_path: Path) -> None:
        lista = tmp_path / "iocs.csv"
        lista.write_text(
            f"{SHA256_EXT},53,amostra.bin\n{MD5_EXT},,sem_tamanho.bin\n{SHA1_EXT}\n",
            encoding="utf-8",
        )
        entradas = RuleGenerator.ler_lista_de_iocs(lista)
        assert entradas == [
            (SHA256_EXT, 53, "amostra.bin"),
            (MD5_EXT, None, "sem_tamanho.bin"),
            (SHA1_EXT, None, None),
        ]

    def test_ignora_comentarios_e_linhas_vazias(self, tmp_path: Path) -> None:
        lista = tmp_path / "iocs.txt"
        lista.write_text(
            f"# feed do dia\n\n{SHA256_EXT},53\n\n# fim\n", encoding="utf-8"
        )
        assert len(RuleGenerator.ler_lista_de_iocs(lista)) == 1

    def test_cabecalho_depois_de_comentario(self, tmp_path: Path) -> None:
        """O cabecalho e a primeira linha UTIL, nao a linha 1 do arquivo.

        Regressao: a deteccao presa ao numero da linha quebrava quando havia
        comentario antes, e o cabecalho virava um IoC de hash invalido.
        """
        lista = tmp_path / "iocs.csv"
        lista.write_text(
            f"# exportado do feed\nhash,size,name\n{SHA256_EXT},53,a.bin\n",
            encoding="utf-8",
        )
        entradas = RuleGenerator.ler_lista_de_iocs(lista)
        assert entradas == [(SHA256_EXT, 53, "a.bin")]

    def test_aceita_ponto_e_virgula_e_tab(self, tmp_path: Path) -> None:
        lista = tmp_path / "iocs.txt"
        lista.write_text(f"{SHA256_EXT};53;a.bin\n{MD5_EXT}\t99\tb.bin\n", encoding="utf-8")
        entradas = RuleGenerator.ler_lista_de_iocs(lista)
        assert [e[1] for e in entradas] == [53, 99]

    def test_tamanho_nao_numerico_aponta_a_linha(self, tmp_path: Path) -> None:
        lista = tmp_path / "iocs.csv"
        lista.write_text(f"{SHA256_EXT},muito grande\n", encoding="utf-8")
        with pytest.raises(RuleGenerationError, match="Linha 1"):
            RuleGenerator.ler_lista_de_iocs(lista)

    def test_arquivo_inexistente(self, tmp_path: Path) -> None:
        with pytest.raises(RuleGenerationError, match="nao encontrada"):
            RuleGenerator.ler_lista_de_iocs(tmp_path / "nao_existe.csv")


# ----------------------------------------------------------------------
# 2. Escape de caracteres (bug real em caminhos do Windows)
# ----------------------------------------------------------------------
class TestEscape:
    def test_barra_invertida_e_escapada(self) -> None:
        assert escape_yara_string(r"D:\nova\teste") == r"D:\\nova\\teste"

    def test_aspas_sao_escapadas(self) -> None:
        assert escape_yara_string('arquivo "x".txt') == 'arquivo \\"x\\".txt'

    def test_nome_com_aspas_ainda_compila(self, gerador: RuleGenerator) -> None:
        """Nome hostil nao pode quebrar a regra gerada."""
        hostil = EventIoC(
            file_path=r"C:\tmp\a\nova",
            file_name='ex"filtra\\cao.txt',
            sha256="ab" * 32, file_size=42, event_type=EVENT_CREATED,
        )
        codigo = gerador.render_yara_source(hostil)
        assert yara.compile(source=codigo) is not None

    def test_sanitize_identifier_gera_nome_valido(self) -> None:
        assert sanitize_identifier("DL_Block_192.168.1.100") == "DL_Block_192_168_1_100"
        assert sanitize_identifier("9abc").startswith("DL_")


# ----------------------------------------------------------------------
# 3. Regras de firewall
# ----------------------------------------------------------------------
class TestFirewallRule:
    def test_windows_gera_ps1_com_netsh(self, gerador: RuleGenerator, ioc: EventIoC) -> None:
        caminho = Path(gerador.generate_firewall_rule(ioc, "windows"))
        assert caminho.name == "firewall_block_192_168_1_100.ps1"
        conteudo = caminho.read_text(encoding="utf-8")
        assert "netsh advfirewall firewall add rule" in conteudo
        assert "remoteip=192.168.1.100" in conteudo
        assert "dir=in" in conteudo and "dir=out" in conteudo

    def test_linux_iptables_gera_sh(self, gerador: RuleGenerator, ioc: EventIoC) -> None:
        caminho = Path(gerador.generate_firewall_rule(ioc, "linux_iptables"))
        assert caminho.name == "firewall_block_192_168_1_100.sh"
        conteudo = caminho.read_text(encoding="utf-8")
        assert conteudo.startswith("#!/usr/bin/env bash")
        assert "iptables -A INPUT -s 192.168.1.100 -j DROP" in conteudo
        assert "netsh" not in conteudo

    def test_linux_nft_gera_sh(self, gerador: RuleGenerator, ioc: EventIoC) -> None:
        caminho = Path(gerador.generate_firewall_rule(ioc, "linux_nft"))
        conteudo = caminho.read_text(encoding="utf-8")
        assert conteudo.startswith("#!/usr/bin/env bash")
        assert "nft add rule inet deception_loop input ip saddr 192.168.1.100 drop" in conteudo
        assert "iptables" not in conteudo

    @pytest.mark.parametrize("plataforma", sorted(PLATFORM_EXTENSIONS))
    def test_todas_plataformas_citam_o_ioc(
        self, gerador: RuleGenerator, ioc: EventIoC, plataforma: str
    ) -> None:
        conteudo = gerador.render_firewall_source(ioc, plataforma)
        assert ioc.source_ip in conteudo
        assert ioc.sha256 in conteudo
        assert "senhas_confidenciais.txt" in conteudo

    def test_script_linux_tem_sintaxe_bash_valida(
        self, gerador: RuleGenerator, ioc: EventIoC, tmp_path: Path
    ) -> None:
        """Valida com 'bash -n' se houver bash disponivel na maquina."""
        import shutil
        import subprocess

        bash = shutil.which("bash")
        if not bash:
            pytest.skip("bash indisponivel nesta maquina")
        # No Windows, 'bash.exe' pode ser o stub do WSL sem distro instalada:
        # ele existe no PATH mas falha ao executar qualquer coisa.
        try:
            sonda = subprocess.run(
                [bash, "-c", "exit 0"], capture_output=True, text=True, timeout=15
            )
        except (OSError, subprocess.TimeoutExpired):
            pytest.skip("bash presente no PATH mas nao executavel")
        if sonda.returncode != 0:
            pytest.skip(f"bash nao funcional: {sonda.stderr.strip()}")

        caminho = gerador.generate_firewall_rule(ioc, "linux_iptables")
        resultado = subprocess.run(
            [bash, "-n", caminho], capture_output=True, text=True
        )
        assert resultado.returncode == 0, resultado.stderr

    def test_plataforma_desconhecida_e_rejeitada(
        self, gerador: RuleGenerator, ioc: EventIoC
    ) -> None:
        with pytest.raises(RuleGenerationError, match="Plataforma nao suportada"):
            gerador.generate_firewall_rule(ioc, "solaris_ipf")

    def test_ipv6_gera_nome_de_arquivo_valido(self, gerador: RuleGenerator) -> None:
        """Dois-pontos sao invalidos em nomes de arquivo no Windows."""
        ipv6 = EventIoC(
            file_path="/tmp/x", file_name="x.txt", sha256="cd" * 32,
            file_size=5, source_ip="2001:db8::1", event_type=EVENT_CREATED,
        )
        caminho = Path(gerador.generate_firewall_rule(ipv6, "windows"))
        assert ":" not in caminho.name
        assert caminho.is_file()


# ----------------------------------------------------------------------
# 4. Pipeline unificado
# ----------------------------------------------------------------------
class TestProcessIoC:
    def test_retorna_ambos_os_caminhos(self, gerador: RuleGenerator, ioc: EventIoC) -> None:
        resultado = gerador.process_ioc(ioc)
        assert set(resultado) == {"yara_rule_path", "firewall_rule_path"}
        assert Path(resultado["yara_rule_path"]).is_file()
        assert Path(resultado["firewall_rule_path"]).is_file()

    def test_respeita_a_plataforma_escolhida(
        self, gerador: RuleGenerator, ioc: EventIoC
    ) -> None:
        resultado = gerador.process_ioc(ioc, platform_target="linux_nft")
        assert resultado["firewall_rule_path"].endswith(".sh")

    def test_cria_o_diretorio_de_regras_se_ausente(
        self, ioc: EventIoC, tmp_path: Path
    ) -> None:
        destino = tmp_path / "nao" / "existe" / "rules"
        gen = RuleGenerator(REAL_TEMPLATES, destino)
        gen.process_ioc(ioc)
        assert destino.is_dir()
        assert len(list(destino.iterdir())) == 2


# ----------------------------------------------------------------------
# 5. Tratamento de erros: templates ausentes e corrompidos
# ----------------------------------------------------------------------
class TestTratamentoDeErros:
    def test_diretorio_de_templates_inexistente(self, tmp_path: Path) -> None:
        with pytest.raises(TemplateRenderError, match="Diretorio de templates inexistente"):
            RuleGenerator(tmp_path / "nao_existe", tmp_path / "rules")

    def test_template_yara_ausente(self, tmp_path: Path, ioc: EventIoC) -> None:
        vazio = tmp_path / "templates"
        vazio.mkdir()
        gen = RuleGenerator(vazio, tmp_path / "rules")
        with pytest.raises(TemplateRenderError, match="nao encontrado"):
            gen.generate_yara_rule(ioc)

    def test_template_firewall_ausente(self, tmp_path: Path, ioc: EventIoC) -> None:
        parcial = tmp_path / "templates"
        parcial.mkdir()
        (parcial / "yara_template.j2").write_text(
            "rule {{ rule_name }} { condition: true }", encoding="utf-8"
        )
        gen = RuleGenerator(parcial, tmp_path / "rules")
        with pytest.raises(TemplateRenderError, match="firewall_template.j2.*nao encontrado"):
            gen.generate_firewall_rule(ioc)

    def test_template_com_jinja2_corrompido(self, tmp_path: Path, ioc: EventIoC) -> None:
        """Chave de bloco nao fechada -> TemplateSyntaxError virando erro nosso."""
        quebrado = tmp_path / "templates"
        quebrado.mkdir()
        (quebrado / "yara_template.j2").write_text(
            "rule {{ rule_name }\n{% for x in %}\n{ condition: true }", encoding="utf-8"
        )
        gen = RuleGenerator(quebrado, tmp_path / "rules")
        with pytest.raises(TemplateRenderError, match="corrompido"):
            gen.generate_yara_rule(ioc)

    def test_template_com_variavel_inexistente(self, tmp_path: Path, ioc: EventIoC) -> None:
        """StrictUndefined: variavel nao fornecida falha em vez de virar vazio."""
        quebrado = tmp_path / "templates"
        quebrado.mkdir()
        (quebrado / "yara_template.j2").write_text(
            "rule {{ variavel_que_nao_existe }} { condition: true }", encoding="utf-8"
        )
        gen = RuleGenerator(quebrado, tmp_path / "rules")
        with pytest.raises(TemplateRenderError, match="Falha ao renderizar"):
            gen.generate_yara_rule(ioc)

    def test_yara_invalido_levanta_excecao_explicativa(self, tmp_path: Path, ioc: EventIoC) -> None:
        """Template sintaticamente valido em Jinja2, mas que produz YARA quebrado."""
        ruim = tmp_path / "templates"
        ruim.mkdir()
        (ruim / "yara_template.j2").write_text(
            "rule {{ rule_name }} { isto nao e yara valido", encoding="utf-8"
        )
        gen = RuleGenerator(ruim, tmp_path / "rules")

        with pytest.raises(YaraValidationError) as info:
            gen.generate_yara_rule(ioc)

        mensagem = str(info.value)
        assert "nao compilou" in mensagem
        assert "codigo rejeitado" in mensagem  # inclui o fonte numerado
        assert "1 |" in mensagem

    def test_regra_invalida_nao_e_gravada_em_disco(self, tmp_path: Path, ioc: EventIoC) -> None:
        """Validacao acontece antes da escrita: nada de .yar quebrado em rules/."""
        ruim = tmp_path / "templates"
        ruim.mkdir()
        (ruim / "yara_template.j2").write_text("rule {{ rule_name }} {", encoding="utf-8")
        saida = tmp_path / "rules"
        gen = RuleGenerator(ruim, saida)

        with pytest.raises(YaraValidationError):
            gen.generate_yara_rule(ioc)

        assert list(saida.iterdir()) == []


# ----------------------------------------------------------------------
# 6. Integracao monitor -> gerador
# ----------------------------------------------------------------------
class TestIntegracaoComMonitor:
    def test_ioc_do_monitor_vira_regra_compilavel(self, tmp_path: Path) -> None:
        """Fluxo real: evento na isca -> IoC -> regra YARA que casa com o arquivo."""
        from src.bait.monitor import HoneypotMonitor

        honeypot = tmp_path / "honeypot"
        honeypot.mkdir()
        monitor = HoneypotMonitor(honeypot)
        gen = RuleGenerator(REAL_TEMPLATES, tmp_path / "rules")

        gerados: list[dict[str, str]] = []
        monitor.register_callback(lambda i: gerados.append(gen.process_ioc(i)))

        exfiltrado = honeypot / "dump_roubado.txt"
        exfiltrado.write_bytes(b"credenciais exfiltradas do honeypot")
        monitor.process_path(exfiltrado, "created")

        assert len(gerados) == 1
        regras = yara.compile(filepath=gerados[0]["yara_rule_path"])
        assert len(regras.match(str(exfiltrado))) == 1

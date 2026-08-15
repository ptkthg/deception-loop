"""Testes do modulo de isca: hash SHA256 e disparo de eventos."""

from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path

import pytest

from src.bait.models import EVENT_CREATED, EVENT_MODIFIED, EventIoC
from src.bait.monitor import HoneypotMonitor, compute_sha256, is_temporary

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REAL_HONEYPOT = PROJECT_ROOT / "honeypot"

# Tempo maximo de espera pelo watchdog. O backend do Windows
# (ReadDirectoryChangesW) costuma entregar em <100ms, mas damos folga.
EVENT_TIMEOUT = 10.0


@pytest.fixture
def honeypot(tmp_path: Path) -> Path:
    """Diretorio de isca isolado, com uma isca ja presente (baseline)."""
    directory = tmp_path / "honeypot"
    directory.mkdir()
    (directory / "senhas_confidenciais.txt").write_text(
        "usuario = adm\nsenha = isca\n", encoding="utf-8"
    )
    return directory


class Collector:
    """Callback que acumula IoCs e sinaliza a chegada de cada um."""

    def __init__(self) -> None:
        self.events: list[EventIoC] = []
        self.received = threading.Event()
        self._lock = threading.Lock()

    def __call__(self, ioc: EventIoC) -> None:
        with self._lock:
            self.events.append(ioc)
        self.received.set()

    def wait_for(self, count: int = 1, timeout: float = EVENT_TIMEOUT) -> bool:
        """Aguarda ate acumular ``count`` eventos."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if len(self.events) >= count:
                    return True
            time.sleep(0.05)
        with self._lock:
            return len(self.events) >= count


# ----------------------------------------------------------------------
# 1. Hash SHA256
# ----------------------------------------------------------------------
class TestSha256:
    def test_hash_confere_com_valor_conhecido(self, tmp_path: Path) -> None:
        """SHA256 de "abc" e um vetor de teste publicado do NIST."""
        alvo = tmp_path / "abc.txt"
        alvo.write_bytes(b"abc")
        esperado = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        assert compute_sha256(alvo) == esperado

    def test_hash_confere_com_hashlib(self, tmp_path: Path) -> None:
        conteudo = b"credenciais falsas do honeypot\n" * 10
        alvo = tmp_path / "isca.txt"
        alvo.write_bytes(conteudo)
        assert compute_sha256(alvo) == hashlib.sha256(conteudo).hexdigest()

    def test_hash_de_arquivo_maior_que_um_bloco(self, tmp_path: Path) -> None:
        """Valida a leitura em chunks de 64 KiB (arquivo de 200 KiB)."""
        conteudo = bytes(range(256)) * 800
        alvo = tmp_path / "grande.bin"
        alvo.write_bytes(conteudo)
        assert len(conteudo) > 65_536
        assert compute_sha256(alvo) == hashlib.sha256(conteudo).hexdigest()

    def test_hash_muda_quando_conteudo_muda(self, tmp_path: Path) -> None:
        alvo = tmp_path / "mutavel.txt"
        alvo.write_text("original", encoding="utf-8")
        antes = compute_sha256(alvo)
        alvo.write_text("adulterado", encoding="utf-8")
        assert compute_sha256(alvo) != antes

    def test_arquivo_inexistente_devolve_none(self, tmp_path: Path) -> None:
        assert compute_sha256(tmp_path / "nao_existe.txt") is None

    def test_hash_da_isca_real_do_projeto(self) -> None:
        """A isca de demonstracao existe e tem hash valido de 64 hex."""
        isca = REAL_HONEYPOT / "senhas_confidenciais.txt"
        assert isca.is_file(), f"isca de demonstracao ausente em {isca}"
        digest = compute_sha256(isca)
        assert digest is not None
        assert len(digest) == 64
        assert all(c in "0123456789abcdef" for c in digest)


# ----------------------------------------------------------------------
# 2. Filtro de temporarios
# ----------------------------------------------------------------------
class TestFiltroDeTemporarios:
    @pytest.mark.parametrize(
        "nome",
        ["dados.tmp", "notas.swp", "arquivo.part", "x.crdownload", "~$relatorio.docx",
         "config.txt~", "base.lock"],
    )
    def test_temporarios_sao_ignorados(self, nome: str) -> None:
        assert is_temporary(Path(nome)) is True

    @pytest.mark.parametrize(
        "nome", ["senhas_confidenciais.txt", "folha.xlsx", "backup.sql", "chave.pem"]
    )
    def test_arquivos_reais_nao_sao_ignorados(self, nome: str) -> None:
        assert is_temporary(Path(nome)) is False

    def test_temporario_nao_gera_ioc(self, honeypot: Path) -> None:
        monitor = HoneypotMonitor(honeypot)
        coletor = Collector()
        monitor.register_callback(coletor)

        temporario = honeypot / "vazamento.tmp"
        temporario.write_text("dados parciais", encoding="utf-8")

        assert monitor.process_path(temporario, EVENT_CREATED) is None
        assert coletor.events == []


# ----------------------------------------------------------------------
# 3. Baseline e deduplicacao
# ----------------------------------------------------------------------
class TestBaseline:
    def test_leitura_inicial_da_isca_nao_gera_ioc(self, honeypot: Path) -> None:
        """A isca ja existente entra no baseline e nao dispara evento."""
        monitor = HoneypotMonitor(honeypot)
        coletor = Collector()
        monitor.register_callback(coletor)

        isca = honeypot / "senhas_confidenciais.txt"
        assert monitor.process_path(isca, EVENT_MODIFIED) is None
        assert coletor.events == []

    def test_modificacao_real_da_isca_gera_ioc(self, honeypot: Path) -> None:
        monitor = HoneypotMonitor(honeypot)
        coletor = Collector()
        monitor.register_callback(coletor)

        isca = honeypot / "senhas_confidenciais.txt"
        isca.write_text("usuario = adm\nsenha = ROUBADA\n", encoding="utf-8")

        ioc = monitor.process_path(isca, EVENT_MODIFIED)
        assert ioc is not None
        assert ioc.event_type == EVENT_MODIFIED
        assert len(coletor.events) == 1

    def test_evento_duplicado_gera_um_unico_ioc(self, honeypot: Path) -> None:
        """O Windows dispara varios 'modified' por escrita; deduplicamos por hash."""
        monitor = HoneypotMonitor(honeypot)
        coletor = Collector()
        monitor.register_callback(coletor)

        novo = honeypot / "exfiltrado.txt"
        novo.write_text("conteudo", encoding="utf-8")

        assert monitor.process_path(novo, EVENT_CREATED) is not None
        assert monitor.process_path(novo, EVENT_MODIFIED) is None
        assert monitor.process_path(novo, EVENT_MODIFIED) is None
        assert len(coletor.events) == 1


# ----------------------------------------------------------------------
# 4. Montagem do EventIoC
# ----------------------------------------------------------------------
class TestEventIoC:
    def test_campos_do_ioc_sao_preenchidos(self, honeypot: Path) -> None:
        monitor = HoneypotMonitor(honeypot, source_ip="10.0.0.66")
        conteudo = b"dump de credenciais"
        alvo = honeypot / "novo_dump.txt"
        alvo.write_bytes(conteudo)

        ioc = monitor.process_path(alvo, EVENT_CREATED)

        assert ioc is not None
        assert ioc.file_name == "novo_dump.txt"
        assert Path(ioc.file_path) == alvo.resolve()
        assert ioc.sha256 == hashlib.sha256(conteudo).hexdigest()
        assert ioc.file_size == len(conteudo)
        assert ioc.source_ip == "10.0.0.66"
        assert ioc.event_type == EVENT_CREATED
        assert ioc.timestamp
        # Cabecalho em hex: identifica o conteudo quando o YARA nao tem hash.
        assert ioc.header_hex == " ".join(f"{b:02X}" for b in conteudo[:32])

    def test_source_ip_padrao_de_simulacao(self, honeypot: Path) -> None:
        monitor = HoneypotMonitor(honeypot)
        alvo = honeypot / "isca2.txt"
        alvo.write_text("x", encoding="utf-8")
        ioc = monitor.process_path(alvo, EVENT_CREATED)
        assert ioc is not None
        assert ioc.source_ip == "192.168.1.100"

    def test_to_dict_serializa_todos_os_campos(self) -> None:
        ioc = EventIoC(
            file_path="/tmp/a.txt", file_name="a.txt", sha256="ab" * 32,
            file_size=10, event_type=EVENT_CREATED,
        )
        dados = ioc.to_dict()
        assert set(dados) == {
            "file_path", "file_name", "sha256", "file_size",
            "timestamp", "source_ip", "event_type",
            # Identificador alternativo, usado quando o build do YARA nao
            # expoe hash.sha256 (yara-python compilado sem OpenSSL).
            "header_hex",
        }

    def test_event_type_invalido_e_rejeitado(self) -> None:
        with pytest.raises(ValueError, match="event_type invalido"):
            EventIoC(
                file_path="/tmp/a", file_name="a", sha256="0" * 64,
                file_size=1, event_type="deleted",
            )


# ----------------------------------------------------------------------
# 5. Callbacks
# ----------------------------------------------------------------------
class TestCallbacks:
    def test_varios_callbacks_sao_disparados(self, honeypot: Path) -> None:
        monitor = HoneypotMonitor(honeypot)
        a, b = Collector(), Collector()
        monitor.register_callback(a)
        monitor.register_callback(b)

        alvo = honeypot / "n.txt"
        alvo.write_text("x", encoding="utf-8")
        monitor.process_path(alvo, EVENT_CREATED)

        assert len(a.events) == 1
        assert len(b.events) == 1

    def test_callback_que_falha_nao_impede_os_demais(self, honeypot: Path) -> None:
        monitor = HoneypotMonitor(honeypot)

        def quebrado(ioc: EventIoC) -> None:
            raise RuntimeError("falha proposital")

        bom = Collector()
        monitor.register_callback(quebrado)
        monitor.register_callback(bom)

        alvo = honeypot / "n.txt"
        alvo.write_text("x", encoding="utf-8")
        ioc = monitor.process_path(alvo, EVENT_CREATED)

        assert ioc is not None
        assert len(bom.events) == 1

    def test_callback_nao_chamavel_e_rejeitado(self, honeypot: Path) -> None:
        monitor = HoneypotMonitor(honeypot)
        with pytest.raises(TypeError):
            monitor.register_callback("nao sou funcao")  # type: ignore[arg-type]

    def test_unregister_para_de_receber(self, honeypot: Path) -> None:
        monitor = HoneypotMonitor(honeypot)
        coletor = Collector()
        monitor.register_callback(coletor)
        monitor.unregister_callback(coletor)

        alvo = honeypot / "n.txt"
        alvo.write_text("x", encoding="utf-8")
        monitor.process_path(alvo, EVENT_CREATED)

        assert coletor.events == []


# ----------------------------------------------------------------------
# 6. Integracao real com o watchdog (observer em thread)
# ----------------------------------------------------------------------
class TestObservadorReal:
    def test_arquivo_novo_dispara_callback(self, honeypot: Path) -> None:
        """Escreve um arquivo na isca com o observer ligado e espera o IoC."""
        monitor = HoneypotMonitor(honeypot)
        coletor = Collector()
        monitor.register_callback(coletor)

        with monitor:
            assert monitor.is_running
            time.sleep(0.3)  # deixa o observer assentar antes de escrever
            (honeypot / "exfiltracao.txt").write_text(
                "dados roubados da isca", encoding="utf-8"
            )
            assert coletor.wait_for(1), "nenhum IoC recebido dentro do timeout"

        assert not monitor.is_running
        ioc = coletor.events[0]
        assert ioc.file_name == "exfiltracao.txt"
        assert ioc.event_type == EVENT_CREATED
        assert ioc.sha256 == hashlib.sha256(
            "dados roubados da isca".encode("utf-8")
        ).hexdigest()

    def test_modificacao_da_isca_dispara_callback(self, honeypot: Path) -> None:
        monitor = HoneypotMonitor(honeypot)
        coletor = Collector()
        monitor.register_callback(coletor)

        with monitor:
            time.sleep(0.3)
            (honeypot / "senhas_confidenciais.txt").write_text(
                "usuario = adm\nsenha = ALTERADA_PELO_ATACANTE\n", encoding="utf-8"
            )
            assert coletor.wait_for(1), "nenhum IoC recebido dentro do timeout"

        ioc = coletor.events[0]
        assert ioc.file_name == "senhas_confidenciais.txt"
        assert ioc.event_type == EVENT_MODIFIED
        assert ioc.file_size > 0

    def test_observer_ignora_temporarios_em_tempo_real(self, honeypot: Path) -> None:
        monitor = HoneypotMonitor(honeypot)
        coletor = Collector()
        monitor.register_callback(coletor)

        with monitor:
            time.sleep(0.3)
            (honeypot / "ruido.tmp").write_text("lixo", encoding="utf-8")
            (honeypot / "real.txt").write_text("conteudo real", encoding="utf-8")
            assert coletor.wait_for(1), "nenhum IoC recebido dentro do timeout"
            time.sleep(0.5)  # margem para um evento indevido do .tmp aparecer

        nomes = [e.file_name for e in coletor.events]
        assert "ruido.tmp" not in nomes
        assert "real.txt" in nomes

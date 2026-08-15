"""Monitoramento de arquivos-isca (honeyfiles) via watchdog.

Observa um diretorio de isca e, a cada criacao ou modificacao de arquivo,
calcula o SHA256 real do conteudo e emite um :class:`EventIoC` para os
callbacks registrados.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .models import EVENT_CREATED, EVENT_MODIFIED, DEFAULT_SOURCE_IP, EventIoC

logger = logging.getLogger(__name__)

IoCCallback = Callable[[EventIoC], None]

#: Sufixos de arquivos temporarios/parciais que nunca geram IoC.
TEMP_SUFFIXES = frozenset(
    {
        ".tmp", ".temp", ".swp", ".swx", ".swo", ".part", ".partial",
        ".crdownload", ".download", ".lock", ".bak", ".~lock",
    }
)

#: Prefixos de nomes gerados por editores e pelo Office.
TEMP_PREFIXES = ("~$", "~", ".~", ".goutputstream")

CHUNK_SIZE = 65_536


def is_temporary(path: Path) -> bool:
    """True para arquivos temporarios de editores/downloads, que devem ser ignorados."""
    name = path.name
    if name.startswith(TEMP_PREFIXES) or name.endswith("~"):
        return True
    return path.suffix.lower() in TEMP_SUFFIXES


def compute_sha256(path: Path, retries: int = 5, delay: float = 0.05) -> str | None:
    """SHA256 do conteudo do arquivo, lido em blocos.

    O evento do watchdog costuma chegar antes de o escritor liberar o handle,
    especialmente no Windows. Tentamos novamente algumas vezes e devolvemos
    ``None`` se o arquivo continuar inacessivel ou tiver sumido.
    """
    for attempt in range(retries):
        try:
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
                    digest.update(chunk)
            return digest.hexdigest()
        except FileNotFoundError:
            return None
        except (PermissionError, OSError):
            if attempt == retries - 1:
                logger.warning("Nao foi possivel ler %s para hash", path)
                return None
            time.sleep(delay)
    return None


#: Quantos bytes do inicio do arquivo entram no cabecalho hexadecimal.
TAMANHO_HEADER = 32


def hex_do_inicio(path: Path, n: int = TAMANHO_HEADER) -> str:
    """Primeiros ``n`` bytes do arquivo em hexadecimal separado por espaco.

    Serve de identificador de conteudo quando o modulo "hash" do YARA nao esta
    disponivel (yara-python compilado sem OpenSSL). Combinado com o tamanho
    exato do arquivo, e um criterio forte — ainda que nao criptografico.
    """
    try:
        with path.open("rb") as handle:
            dados = handle.read(n)
    except OSError:
        return ""
    return " ".join(f"{b:02X}" for b in dados)


class BaitEventHandler(FileSystemEventHandler):
    """Traduz eventos brutos do watchdog em :class:`EventIoC`."""

    def __init__(self, monitor: "HoneypotMonitor") -> None:
        self._monitor = monitor

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._monitor.process_path(Path(str(event.src_path)), EVENT_CREATED)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._monitor.process_path(Path(str(event.src_path)), EVENT_MODIFIED)

    def on_moved(self, event: FileSystemEvent) -> None:
        # Editores salvam via arquivo temporario + rename: o destino e o
        # conteudo real e chega como "created" no diretorio observado.
        if not event.is_directory:
            dest = getattr(event, "dest_path", None)
            if dest:
                self._monitor.process_path(Path(str(dest)), EVENT_CREATED)


class HoneypotMonitor:
    """Observa o diretorio de isca e emite IoCs para os callbacks registrados.

    Exemplo::

        monitor = HoneypotMonitor("honeypot")
        monitor.register_callback(lambda ioc: print(ioc))
        monitor.start()
        ...
        monitor.stop()
    """

    def __init__(
        self,
        honeypot_dir: str | Path,
        source_ip: str = DEFAULT_SOURCE_IP,
        recursive: bool = True,
        baseline: bool = True,
    ) -> None:
        self.honeypot_dir = Path(honeypot_dir).resolve()
        self.source_ip = source_ip
        self.recursive = recursive

        self._callbacks: list[IoCCallback] = []
        self._observer: Observer | None = None
        self._lock = threading.Lock()
        # path -> ultimo sha256 conhecido. Suprime a leitura inicial das iscas
        # e os eventos duplicados que o Windows dispara para uma unica escrita.
        self._known_hashes: dict[str, str] = {}

        self.honeypot_dir.mkdir(parents=True, exist_ok=True)
        if baseline:
            self._snapshot_baseline()

    # ------------------------------------------------------------------
    # Callbacks
    # ------------------------------------------------------------------
    def register_callback(self, callback: IoCCallback) -> IoCCallback:
        """Registra um callback disparado a cada novo IoC. Usavel como decorador."""
        if not callable(callback):
            raise TypeError("O callback precisa ser chamavel.")
        with self._lock:
            if callback not in self._callbacks:
                self._callbacks.append(callback)
        return callback

    def unregister_callback(self, callback: IoCCallback) -> None:
        with self._lock:
            if callback in self._callbacks:
                self._callbacks.remove(callback)

    def _dispatch(self, ioc: EventIoC) -> None:
        with self._lock:
            callbacks = list(self._callbacks)
        for callback in callbacks:
            try:
                callback(ioc)
            except Exception:  # um callback ruim nao derruba o observer
                logger.exception("Callback %r falhou ao tratar %s", callback, ioc)

    # ------------------------------------------------------------------
    # Baseline e processamento
    # ------------------------------------------------------------------
    def _snapshot_baseline(self) -> None:
        """Registra o hash das iscas ja existentes.

        Sem isso, a varredura inicial de arquivos como ``senhas_confidenciais.txt``
        geraria IoCs falsos logo na inicializacao.
        """
        pattern = "**/*" if self.recursive else "*"
        for path in self.honeypot_dir.glob(pattern):
            if path.is_file() and not is_temporary(path):
                digest = compute_sha256(path)
                if digest:
                    self._known_hashes[str(path.resolve())] = digest
        logger.debug("Baseline com %d isca(s).", len(self._known_hashes))

    def process_path(self, path: Path, event_type: str) -> EventIoC | None:
        """Avalia um caminho e emite um IoC se houver mudanca real de conteudo.

        Devolve o :class:`EventIoC` emitido, ou ``None`` se o evento foi
        descartado (temporario, ilegivel, ou conteudo identico ao ja conhecido).
        """
        if is_temporary(path):
            logger.debug("Ignorado (temporario): %s", path)
            return None

        try:
            resolved = path.resolve()
        except OSError:
            return None

        if not resolved.is_file():
            return None

        digest = compute_sha256(resolved)
        if digest is None:
            return None

        key = str(resolved)
        with self._lock:
            previous = self._known_hashes.get(key)
            if previous == digest:
                # Conteudo inalterado: leitura inicial ou evento duplicado.
                logger.debug("Ignorado (conteudo inalterado): %s", resolved)
                return None
            is_new = previous is None
            self._known_hashes[key] = digest

        # Um arquivo desconhecido ate agora e sempre uma criacao, mesmo que o
        # watchdog tenha reportado apenas "modified".
        effective_type = EVENT_CREATED if is_new else event_type

        try:
            size = resolved.stat().st_size
        except OSError:
            size = 0

        ioc = EventIoC(
            file_path=str(resolved),
            file_name=resolved.name,
            sha256=digest,
            file_size=size,
            source_ip=self.source_ip,
            event_type=effective_type,
            header_hex=hex_do_inicio(resolved),
        )
        logger.info("IoC gerado: %s", ioc)
        self._dispatch(ioc)
        return ioc

    # ------------------------------------------------------------------
    # Ciclo de vida
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._observer is not None and self._observer.is_alive()

    def start(self) -> None:
        """Inicia a observacao em thread separada (nao bloqueante)."""
        if self.is_running:
            logger.warning("Monitor ja esta em execucao.")
            return
        observer = Observer()
        observer.schedule(
            BaitEventHandler(self), str(self.honeypot_dir), recursive=self.recursive
        )
        observer.start()
        self._observer = observer
        logger.info("Monitorando isca em %s", self.honeypot_dir)

    def stop(self, timeout: float = 5.0) -> None:
        """Para a observacao e aguarda o encerramento da thread."""
        if self._observer is None:
            return
        self._observer.stop()
        self._observer.join(timeout)
        self._observer = None
        logger.info("Monitor encerrado.")

    def __enter__(self) -> "HoneypotMonitor":
        self.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.stop()

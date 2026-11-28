"""Vercel Python function and local HTTP adapter for the public demo."""
from __future__ import annotations

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import yara

from src.engine.rule_generator import RuleGenerationError, hash_disponivel
from src.web_demo import generate

MAX_BODY = 16_384
PUBLIC = Path(__file__).resolve().parents[1] / "public"
STATIC_FILES = {"/": ("index.html", "text/html; charset=utf-8"),
                "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                "/styles.css": ("styles.css", "text/css; charset=utf-8"),
                "/favicon.svg": ("favicon.svg", "image/svg+xml")}


class handler(BaseHTTPRequestHandler):
    def _send(self, status: int, value: dict) -> None:
        self._bytes(status, json.dumps(value, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _bytes(self, status: int, data: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path in ("/api", "/api/index"):
            ready = hash_disponivel()
            self._send(200 if ready else 503, {"status": "ok" if ready else "unavailable",
                       "engine": "yara-python", "version": yara.__version__, "hash_module": ready})
        elif path in STATIC_FILES:
            name, content_type = STATIC_FILES[path]
            self._bytes(200, (PUBLIC / name).read_bytes(), content_type)
        else:
            self._send(404, {"error": "Página não encontrada."})

    def do_POST(self) -> None:
        if urlsplit(self.path).path not in ("/api", "/api/index"):
            self._send(404, {"error": "Endpoint não encontrado."})
            return
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            self._send(403, {"error": "Use o formulário da demonstração."})
            return
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            self._send(415, {"error": "Envie application/json."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if not 0 < length <= MAX_BODY:
            self._send(413, {"error": "A requisição deve ter entre 1 byte e 16 KB."})
            return
        try:
            payload = json.loads(self.rfile.read(length))
            result = generate(payload)
        except (ValueError, UnicodeDecodeError):
            # Validated field messages are safe; malformed JSON remains generic.
            self._send(400, {"error": "Dados inválidos. Confira o hash, o tamanho, a plataforma e o IPv4; não use quebras de linha."})
        except (RuleGenerationError, RuntimeError):
            logging.exception("Rule generation failed")
            self._send(503, {"error": "O motor de regras está temporariamente indisponível. Tente novamente."})
        except Exception:
            logging.exception("Unexpected demo failure")
            self._send(500, {"error": "Não foi possível gerar a proteção. Tente novamente."})
        else:
            self._send(200, result)

    def do_OPTIONS(self) -> None:
        self._send(405, {"error": "Método não permitido."})


if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8137
    print(f"Deception Loop: http://127.0.0.1:{port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()

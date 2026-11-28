"""Exercise the actual HTTP handler, including public input boundaries."""
import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from api.index import handler


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=3)


def request(server, method="GET", path="/api", body=None, headers=None):
    connection = http.client.HTTPConnection(*server, timeout=5)
    try:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def test_health_proves_yara_hash_module(server):
    status, headers, body = request(server)
    assert status == 200
    assert json.loads(body)["hash_module"] is True
    assert headers["Cache-Control"] == "no-store"


def test_actual_simulation_endpoint(server):
    status, _, body = request(server, "POST", body=json.dumps({"action": "simulate"}),
                              headers={"Content-Type": "application/json"})
    assert status == 200
    assert json.loads(body)["positive_match"] is True


@pytest.mark.parametrize("body,content_type,expected", [
    ("{", "application/json", 400),
    ("[]", "application/json", 400),
    ('{"action":"simulate","source_ip":"1.2.3.4;id"}', "application/json", 400),
    ("{}", "text/plain", 415),
    ("x" * 16385, "application/json", 413),
])
def test_invalid_http_requests(server, body, content_type, expected):
    status, _, data = request(server, "POST", body=body, headers={"Content-Type": content_type})
    assert status == expected
    assert "Traceback" not in data.decode()


def test_rejects_cross_site_request(server):
    assert request(server, "POST", body='{"action":"simulate"}',
                   headers={"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"})[0] == 403


def test_static_files_and_path_traversal(server):
    status, headers, body = request(server, path="/")
    assert status == 200
    assert b"Deception Loop" in body
    assert "text/html" in headers["Content-Type"]
    assert request(server, path="/../requirements.txt")[0] == 404


def test_two_requests_do_not_share_simulation_data(server):
    payload = '{"action":"simulate"}'
    headers = {"Content-Type": "application/json"}
    one = json.loads(request(server, "POST", body=payload, headers=headers)[2])
    two = json.loads(request(server, "POST", body=payload, headers=headers)[2])
    assert one["ioc"]["sha256"] != two["ioc"]["sha256"]

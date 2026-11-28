"""The public demo uses the real engine in isolated, bounded requests."""
import hashlib
from pathlib import Path

import pytest
import yara

WEB_MODULE = Path(__file__).parents[1] / "src" / "web_demo.py"


def load_demo():
    assert WEB_MODULE.is_file(), "Missing stateless web adapter for Vercel"
    from src.web_demo import generate
    return generate


def test_simulation_returns_compiled_matching_rule_and_firewall():
    generate = load_demo()
    result = generate({"action": "simulate", "platform": "linux_iptables"})
    assert result["mode"] == "simulation"
    assert result["validated"] is True
    assert result["positive_match"] is True
    assert result["negative_match"] is False
    assert len(result["artifacts"]) == 2
    rule = result["artifacts"][0]["content"]
    yara.compile(source=rule)
    assert result["ioc"]["sha256"] in rule
    assert "192.0.2.10" in result["artifacts"][1]["content"]
    assert "REVISE ANTES DE EXECUTAR" in result["artifacts"][1]["content"]


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256"])
def test_external_hash_rule_matches_only_supplied_content(algorithm):
    generate = load_demo()
    sample = b"A harmless public test sample"
    digest = hashlib.new(algorithm, sample).hexdigest()
    result = generate({"action": "hash", "hash": digest, "size": len(sample), "name": "sample.txt"})
    assert result["mode"] == "external_hash"
    compiled = yara.compile(source=result["artifacts"][0]["content"])
    assert compiled.match(data=sample)
    assert not compiled.match(data=b"other sample")
    assert len(result["artifacts"]) == 1
    assert result["positive_match"] is None  # a hash alone is not an uploaded file


@pytest.mark.parametrize("payload", [
    None, [], {"action": "unknown"}, {"action": "hash", "hash": "bad"},
    {"action": "hash", "hash": "a" * 64, "size": 0},
    {"action": "hash", "hash": "a" * 64, "size": True},
    {"action": "hash", "hash": "a" * 64, "size": "1"},
    {"action": "hash", "hash": "a" * 64, "name": "evil\nnetsh command"},
    {"action": "hash", "hash": "a" * 64, "name": "x" * 161},
    {"action": "simulate", "source_ip": "192.0.2.1;whoami"},
    {"action": "simulate", "source_ip": "::1"},
    {"action": "simulate", "platform": "bash;whoami"},
])
def test_rejects_malformed_or_injectable_inputs(payload):
    generate = load_demo()
    with pytest.raises(ValueError):
        generate(payload)


def test_requests_do_not_share_generated_files(tmp_path, monkeypatch):
    generate = load_demo()
    monkeypatch.chdir(tmp_path)
    one = generate({"action": "simulate"})
    two = generate({"action": "simulate"})
    assert one["ioc"]["sha256"] != two["ioc"]["sha256"]
    assert not list(tmp_path.iterdir())

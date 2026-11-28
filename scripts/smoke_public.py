"""Verify a local or deployed demo without modifying persistent state."""
import hashlib
import json
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def main(base):
    def call(payload=None):
        req = Request(base.rstrip("/") + "/api", data=json.dumps(payload).encode() if payload else None,
                      headers={"Content-Type": "application/json"})
        try:
            with urlopen(req, timeout=30) as response:
                return response.status, json.load(response)
        except HTTPError as error:
            return error.code, json.load(error)

    status, health = call()
    assert status == 200 and health["hash_module"], health
    for platform in ("windows", "linux_iptables", "linux_nft"):
        status, result = call({"action": "simulate", "platform": platform})
        assert status == 200, result
        assert result["validated"] and result["positive_match"] and not result["negative_match"]
        assert len(result["artifacts"]) == 2
        assert result["ioc"]["sha256"] in result["artifacts"][0]["content"]
        assert "192.0.2.10" in result["artifacts"][1]["content"]
        print("PASS simulation", platform)
    for algo in ("md5", "sha1", "sha256"):
        digest = hashlib.new(algo, b"harmless sample").hexdigest()
        status, result = call({"action": "hash", "hash": digest})
        assert status == 200 and result["validated"], result
        assert result["positive_match"] is None
        assert f"hash.{algo}" in result["artifacts"][0]["content"]
        print("PASS external hash", algo)
    for payload in ({"action": "hash", "hash": "invalid"},
                    {"action": "simulate", "source_ip": "1.2.3.4;id"},
                    {"action": "simulate", "platform": "shell"}):
        assert call(payload)[0] == 400
    print("PASS invalid inputs; health:", health)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8137")

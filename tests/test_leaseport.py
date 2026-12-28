import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import leaseport_core as lh


def test_parse_ttl():
    assert lh.parse_ttl("30s") == 30
    assert lh.parse_ttl("10m") == 600
    assert lh.parse_ttl("2h") == 7200
    assert lh.parse_ttl("bad") == 7200


def test_redact():
    assert "secret123" not in lh.redact("app --token=secret123 --port 3000")
    assert "hunter2" not in lh.redact("app --password hunter2")


def test_attribute_orphan():
    table = {100: {"name": "node", "ppid": 9999, "cmd": "node server.js", "cwd": ""}}
    owner, _, orphaned = lh.attribute(100, table)
    assert orphaned is True


def test_attribute_agent_parent():
    table = {
        100: {"name": "node", "ppid": 50, "cmd": "node server.js", "cwd": ""},
        50: {"name": "claude", "ppid": 1, "cmd": "claude", "cwd": ""},
        1: {"name": "init", "ppid": 0, "cmd": "", "cwd": ""},
    }
    owner, evidence, orphaned = lh.attribute(100, table)
    assert owner == "Claude Code"
    assert orphaned is False


def test_free_port():
    port = lh.find_free_port(20000)
    assert port is not None and lh.port_free(port)


def test_lease_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(lh, "HOME", tmp_path)
    monkeypatch.setattr(lh, "LEASE_FILE", tmp_path / "leases.json")
    lh.save_leases({"3000": {"owner": "test", "expires": 9999999999, "pid": None}})
    assert "3000" in lh.leases()
    lh.save_leases({"3001": {"owner": "test", "expires": 1, "pid": None}})
    assert lh.leases() == {}  # 过期租约自动过滤

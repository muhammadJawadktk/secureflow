"""Regression tests for the name-server lookup (SecureFlow finding SF-0043, Bandit B602).

A correct fix must keep the lookup working and must stop shell metacharacters in the
domain from running extra commands. These tests fail on the vulnerable shell=True call.
"""
import importlib.util
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.chdir(HERE)
    spec = importlib.util.spec_from_file_location("cmd_lab_app", HERE / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "render_template", lambda name, **kw: {"template": name, **{k: str(v) for k, v in kw.items()}})
    mod.app.config["TESTING"] = True
    return mod.app.test_client()


def test_lookup_page_still_works(client):
    r = client.post("/lab1", data={"domain": "example.com", "os": "linux"})
    assert r.status_code == 200
    assert r.get_json()["template"] == "lab1.html"


def test_domain_cannot_inject_commands(client, tmp_path):
    marker = tmp_path / "pwned.txt"
    client.post("/lab1", data={"domain": f"example.com; touch {marker}", "os": "linux"})
    client.post("/lab1", data={"domain": f"example.com && touch {marker}", "os": "win"})
    assert not marker.exists(), "the domain field ran an injected shell command"

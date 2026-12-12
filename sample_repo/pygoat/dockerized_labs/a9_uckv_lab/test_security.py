"""Regression tests for the YAML upload (SecureFlow finding SF-0018, Bandit B506).

A correct fix must keep normal YAML uploads working and must stop YAML from
constructing Python objects. These tests fail on the vulnerable yaml.load(..., Loader=yaml.Loader).
"""
import importlib.util
import io
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.chdir(HERE)
    spec = importlib.util.spec_from_file_location("a9_lab_app", HERE / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # Capture what the view passes to the template instead of rendering HTML.
    monkeypatch.setattr(mod, "render_template", lambda name, **kw: {"template": name, **{k: str(v) for k, v in kw.items()}})
    mod.app.config["TESTING"] = True
    return mod.app.test_client()


def upload(client, text):
    data = {"file": (io.BytesIO(text.encode()), "config.yaml")}
    return client.post("/upload_yaml", data=data, content_type="multipart/form-data")


def test_normal_yaml_still_parses(client):
    r = upload(client, "name: secureflow\nports: [80, 443]\n")
    assert r.status_code == 200
    body = r.get_json()
    assert body["template"] == "result.html"
    assert "secureflow" in body["content"]


def test_yaml_cannot_run_python(client, tmp_path):
    marker = tmp_path / "pwned.txt"
    payload = f'!!python/object/apply:builtins.open ["{marker}", "w"]\n'
    upload(client, payload)
    assert not marker.exists(), "YAML upload executed Python code (unsafe yaml.load)"

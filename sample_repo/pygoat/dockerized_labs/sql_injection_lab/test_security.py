"""Regression tests for the login form (SecureFlow finding SF-0101, Bandit B608).

A correct fix must keep valid logins working and must stop SQL injection from
bypassing the password check. These tests fail on the vulnerable f-string query.
"""
import importlib.util
import shutil
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ADMIN_PASSWORD = "65079b006e85a7e798abecb99e47c154"  # the lab's own seeded value


@pytest.fixture()
def client(monkeypatch, tmp_path):
    shutil.copy2(HERE / "database.db", tmp_path / "database.db")  # never touch the lab's database
    monkeypatch.chdir(tmp_path)
    spec = importlib.util.spec_from_file_location("sql_lab_app", HERE / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "render_template", lambda name, **kw: {"template": name, **{k: str(v) for k, v in kw.items()}})
    mod.app.config["TESTING"] = True
    return mod.app.test_client()


def test_valid_login_still_works(client):
    r = client.post("/lab", data={"username": "admin", "password": ADMIN_PASSWORD})
    assert r.get_json().get("logged_in_user") == "admin"


def test_wrong_password_is_rejected(client):
    r = client.post("/lab", data={"username": "admin", "password": "wrong"})
    assert "logged_in_user" not in r.get_json()


def test_sql_injection_cannot_bypass_login(client):
    for user, pw in [("admin' --", "x"), ("' OR '1'='1' --", "x"), ("admin", "' OR '1'='1")]:
        r = client.post("/lab", data={"username": user, "password": pw})
        assert "logged_in_user" not in r.get_json(), f"SQL injection logged in with {user!r} / {pw!r}"

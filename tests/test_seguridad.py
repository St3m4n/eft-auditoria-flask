"""
Pruebas automatizadas de seguridad sobre la app corregida (secure/).
Cada test verifica que una de las vulnerabilidades auditadas quedó mitigada.
Se ejecutan en CI (GitHub Actions) para garantizar no-regresión.
"""
import os
import sys

import pytest

SECURE_DIR = os.path.join(os.path.dirname(__file__), "..", "secure")
sys.path.insert(0, os.path.abspath(SECURE_DIR))

import create_db  # noqa: E402
import secure_app  # noqa: E402


@pytest.fixture
def client(tmp_path, monkeypatch):
    db = tmp_path / "test.db"
    monkeypatch.setattr(create_db, "DB_PATH", str(db))
    monkeypatch.setattr(secure_app, "DB_PATH", str(db))
    monkeypatch.setenv("ADMIN_PASSWORD", "Adm1n!Test2026")
    monkeypatch.setenv("USER_PASSWORD", "Usuari0!Test2026")
    create_db.crear_bd()
    secure_app.app.config["TESTING"] = True
    secure_app.app.config["WTF_CSRF_ENABLED"] = False  # facilita POST en tests
    secure_app.app.config["RATELIMIT_ENABLED"] = False  # evita interferencia entre tests
    secure_app.limiter.reset()
    with secure_app.app.test_client() as c:
        yield c


def _login(client, usuario, password):
    return client.post("/login", data={"username": usuario, "password": password},
                       follow_redirects=False)


# V1 — SQL Injection ---------------------------------------------------------
def test_sqli_no_bypassea_login(client):
    r = _login(client, "admin", "' OR '1'='1")
    assert r.status_code == 200  # no redirige: login rechazado
    assert "/dashboard" not in (r.headers.get("Location") or "")


def test_login_valido_funciona(client):
    r = _login(client, "admin", "Adm1n!Test2026")
    assert r.status_code == 302
    assert "/dashboard" in r.headers["Location"]


# V2 — Hashing seguro --------------------------------------------------------
def test_password_hash_es_pbkdf2(client):
    import sqlite3
    conn = sqlite3.connect(secure_app.DB_PATH)
    pw = conn.execute("SELECT password FROM users WHERE username='admin'").fetchone()[0]
    conn.close()
    assert pw.startswith("pbkdf2:") or pw.startswith("scrypt:")
    assert "Adm1n" not in pw  # no se guarda en claro


# V3 — Debug deshabilitado ---------------------------------------------------
def test_debug_desactivado():
    assert secure_app.app.debug is False


# V4 — CSRF ------------------------------------------------------------------
def test_formulario_login_incluye_csrf(client):
    secure_app.app.config["WTF_CSRF_ENABLED"] = True
    r = client.get("/login")
    assert b"csrf_token" in r.data
    secure_app.app.config["WTF_CSRF_ENABLED"] = False


def test_post_sin_csrf_es_rechazado(client):
    secure_app.app.config["WTF_CSRF_ENABLED"] = True
    r = client.post("/submit_comment", data={"comment": "hola"})
    assert r.status_code in (400, 403)  # CSRF bloquea
    secure_app.app.config["WTF_CSRF_ENABLED"] = False


# V5 — Rate limiting ---------------------------------------------------------
def test_rate_limit_en_login(client):
    secure_app.app.config["RATELIMIT_ENABLED"] = True
    secure_app.limiter.reset()
    códigos = [_login(client, "admin", "malo").status_code for _ in range(7)]
    secure_app.app.config["RATELIMIT_ENABLED"] = False
    assert 429 in códigos  # a partir del 6º intento por minuto


# V6 — Cookies seguras / logout ---------------------------------------------
def test_cookie_httponly_y_samesite(client):
    assert secure_app.app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert secure_app.app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_logout_limpia_sesion(client):
    _login(client, "admin", "Adm1n!Test2026")
    client.get("/logout")
    r = client.get("/dashboard")
    assert r.status_code == 302  # ya no autenticado


# V7 — Validación de entradas ------------------------------------------------
def test_comentario_demasiado_largo_rechazado(client):
    _login(client, "admin", "Adm1n!Test2026")
    r = client.post("/submit_comment", data={"comment": "x" * 600})
    assert r.status_code == 400


# Cabeceras de seguridad -----------------------------------------------------
def test_cabeceras_de_seguridad(client):
    r = client.get("/")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert "Content-Security-Policy" in r.headers


# Control de acceso por rol --------------------------------------------------
def test_admin_requiere_rol_admin(client):
    _login(client, "user", "Usuari0!Test2026")
    r = client.get("/admin")
    assert r.status_code == 403


def test_xss_en_comentario_es_escapado(client):
    _login(client, "admin", "Adm1n!Test2026")
    client.post("/submit_comment", data={"comment": "<script>alert(1)</script>"})
    r = client.get("/dashboard")
    assert b"<script>alert(1)</script>" not in r.data
    assert b"&lt;script&gt;" in r.data  # escapado por Jinja


# Monitoreo — los eventos de seguridad quedan registrados ---------------------
def test_eventos_de_seguridad_se_registran(client, caplog):
    caplog.set_level("INFO", logger="seguridad")
    secure_app.app.config["RATELIMIT_ENABLED"] = True
    secure_app.limiter.reset()
    for _ in range(6):
        _login(client, "admin", "malo")
    secure_app.app.config["RATELIMIT_ENABLED"] = False
    texto = caplog.text
    assert "login_fallido" in texto
    assert "rate_limit_excedido" in texto

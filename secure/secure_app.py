"""
Aplicación Flask corregida — EFT OCY1102
=========================================
Versión endurecida de la aplicación auditada. Corrige las 8 debilidades
detectadas aplicando programación defensiva:

  V1 SQLi .............. consultas 100% parametrizadas (CWE-89)
  V2 Hashing ........... Werkzeug PBKDF2 con sal por usuario (CWE-916)
  V3 Debug ............. debug=False + servidor WSGI en producción (CWE-489)
  V4 CSRF .............. Flask-WTF CSRFProtect en todos los formularios (CWE-352)
  V5 Fuerza bruta ...... Flask-Limiter sobre /login (CWE-307)
  V6 Cookies/sesión .... SECURE/HttpOnly/SameSite + logout + timeout (CWE-614)
  V7 Validación ........ longitud y contenido de entradas (CWE-20)
  V8 Conexiones SQLite . cierre garantizado por solicitud (CWE-404)

Además: cabeceras de seguridad (CSP, X-Content-Type-Options, X-Frame-Options,
Referrer-Policy) y registro de eventos de seguridad para monitoreo.
"""
import logging
import os
import sqlite3

from flask import (Flask, abort, g, redirect, render_template, request,
                   session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.security import check_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "example.db")

app = Flask(__name__)

# V6 — Clave secreta persistente fuera del código (variable de entorno).
app.secret_key = os.environ.get("SECRET_KEY", "cambia-esta-clave-en-produccion")

# V6 — Configuración segura de cookies de sesión.
app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=1800,  # 30 min
    WTF_CSRF_TIME_LIMIT=3600,
)

# V4 — Protección CSRF global para todos los formularios POST.
csrf = CSRFProtect(app)

# V5 — Limitación de peticiones (anti fuerza bruta / abuso).
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["2000 per day", "300 per hour"],
    storage_uri="memory://",
)

# --- Registro de eventos de seguridad (para monitoreo / IL 3.2) ------------
sec_logger = logging.getLogger("seguridad")
if not sec_logger.handlers:
    sec_logger.setLevel(logging.INFO)
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter(
        "%(asctime)s [SEGURIDAD] %(levelname)s %(message)s"))
    sec_logger.addHandler(_h)


def log_evento(evento, **extra):
    detalle = " ".join(f"{k}={v}" for k, v in extra.items())
    sec_logger.info("%s ip=%s %s", evento, get_remote_address(), detalle)


# --- Gestión de conexión por solicitud (V8) --------------------------------
def get_db_connection():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# --- Cabeceras de seguridad en toda respuesta ------------------------------
@app.after_request
def cabeceras_seguridad(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' https://maxcdn.bootstrapcdn.com; "
        "img-src 'self' data:; frame-ancestors 'none'"
    )
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return resp


# --- Eventos de seguridad: bloqueos y rechazos -----------------------------
@app.errorhandler(429)
def demasiadas_peticiones(e):
    log_evento("rate_limit_excedido", ruta=request.path, limite=e.description)
    return "Demasiados intentos. Intenta nuevamente más tarde.", 429


@app.errorhandler(CSRFError)
def csrf_invalido(e):
    log_evento("csrf_rechazado", ruta=request.path, motivo=e.description)
    return "Solicitud rechazada: token CSRF ausente o inválido.", 400


# --- Rutas -----------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])  # V5
def login():
    error = None
    if request.method == "POST":
        # V7 — Validación de entradas.
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if not username or not password or len(username) > 64 or len(password) > 128:
            log_evento("login_entrada_invalida", usuario=username[:64])
            return render_template("login.html", error="Datos inválidos."), 400

        # V1 — Consulta siempre parametrizada, sin ramas con SQL dinámico.
        conn = get_db_connection()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        # V2 — Verificación con hash seguro (PBKDF2 + sal) en tiempo constante.
        if user and check_password_hash(user["password"], password):
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            log_evento("login_exitoso", usuario=username, uid=user["id"])
            return redirect(url_for("dashboard"))

        log_evento("login_fallido", usuario=username)
        error = "Credenciales inválidas."
    return render_template("login.html", error=error)


@app.route("/logout")  # V6 — cierre de sesión.
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = get_db_connection()
    comments = conn.execute(
        "SELECT comment FROM comments WHERE user_id = ?", (session["user_id"],)
    ).fetchall()
    # El autoescape de Jinja neutraliza XSS almacenado al renderizar.
    return render_template("dashboard.html",
                           user_id=session["user_id"], comments=comments)


@app.route("/submit_comment", methods=["POST"])
@limiter.limit("20 per minute")
def submit_comment():
    if "user_id" not in session:
        return redirect(url_for("login"))
    # V7 — Validación de longitud y contenido.
    comment = (request.form.get("comment") or "").strip()
    if not comment or len(comment) > 500:
        return "Comentario inválido", 400
    conn = get_db_connection()
    conn.execute("INSERT INTO comments (user_id, comment) VALUES (?, ?)",
                 (session["user_id"], comment))
    conn.commit()
    log_evento("comentario_creado", uid=session["user_id"])
    return redirect(url_for("dashboard"))


@app.route("/admin")
def admin():
    # Control de acceso basado en rol.
    if "user_id" not in session or session.get("role") != "admin":
        log_evento("acceso_admin_denegado", uid=session.get("user_id"))
        abort(403)
    return render_template("admin.html")


if __name__ == "__main__":
    # V3 — Sin modo debug. En producción usar un servidor WSGI (gunicorn/waitress).
    app.run(host="127.0.0.1", port=5001, debug=False)

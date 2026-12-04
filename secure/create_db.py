"""
Inicialización de la base de datos — versión segura.
V2: las contraseñas se almacenan con generate_password_hash (PBKDF2 + sal).
"""
import os
import sqlite3

from werkzeug.security import generate_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "example.db")


def crear_bd():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DROP TABLE IF EXISTS users")
    c.execute("DROP TABLE IF EXISTS comments")
    c.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            comment TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)
    # Credenciales de demostración. En un entorno real se generarían
    # con contraseñas robustas y gestión fuera del repositorio.
    admin_pw = os.environ.get("ADMIN_PASSWORD", "Adm1n!Segura2026")
    user_pw = os.environ.get("USER_PASSWORD", "Usuari0!Segura2026")
    c.execute(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        ("admin", generate_password_hash(admin_pw), "admin"),
    )
    c.execute(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        ("user", generate_password_hash(user_pw), "user"),
    )
    conn.commit()
    conn.close()
    print("Base de datos segura creada con hashes PBKDF2.")


if __name__ == "__main__":
    crear_bd()

"""Lanzador de laboratorio: ejecuta la app original SIN modificarla,
escuchando en 0.0.0.0 para que el contenedor de OWASP ZAP pueda alcanzarla.
Mantiene debug=True tal como en el código original."""
from vulnerable_flask_app import app

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)

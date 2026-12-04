# Bitácora de la auditoría — Trazabilidad de actividades

Auditor: Patricio Zapata · Fecha: 04-12-2026 · Asignatura: OCY1102
Repositorio: https://github.com/St3m4n/eft-auditoria-flask

| # | Actividad | Herramienta / Evidencia | Resultado |
|---|---|---|---|
| 1 | Recepción y revisión del código fuente | `vulnerable/vulnerable_flask_app.py`, `create_db.py` | Línea base establecida (commit `78ba433`) |
| 2 | Análisis estático (SAST) y de dependencias (SCA) | Bandit, pip-audit | 2 hallazgos Bandit, 0 CVE (commit `ccca71d`) |
| 3 | Análisis dinámico (DAST) | OWASP ZAP full scan autenticado | 1 High (SQLi) + 6 Medium + 7 Low |
| 4 | Explotación controlada | `exploits/poc_exploits.py` | SQLi, CSRF, fuerza bruta y debug CONFIRMADOS (commit `d01d539`) |
| 5 | Diseño de correcciones | Programación defensiva | 8 vulnerabilidades mitigadas |
| 6 | Implementación app segura | `secure/secure_app.py` + plantillas | Consultas parametrizadas, PBKDF2, CSRF, rate-limit, cabeceras |
| 7 | Pruebas automatizadas | pytest (`tests/test_seguridad.py`) | 14/14 pruebas en verde (commit `f154792`) |
| 8 | Re-escaneo post-remediación | Bandit, pip-audit, OWASP ZAP | Bandit 0 hallazgos, ZAP sin alertas High, SQLi PASS |
| 9 | Automatización CI/CD | GitHub Actions + Dependabot | Pipeline DevSecOps operativo (commit `877577b`) |
| 10 | Documentación final | Informe + plan de seguridad | Entrega completa |

## Cronología de commits (trazabilidad Git)
```
78ba433  Línea base: aplicación vulnerable entregada por el docente
ccca71d  Escaneo inicial: Bandit, pip-audit y OWASP ZAP sobre la app vulnerable
d01d539  PoC de explotacion: SQLi, CSRF, fuerza bruta y debug confirmados
f154792  App corregida (8 vulnerabilidades), tests pytest y escaneo post-remediacion
877577b  CI DevSecOps (GitHub Actions): tests, Bandit, pip-audit y ZAP + Dependabot
```

## Entorno de pruebas
- App vulnerable: `http://127.0.0.1:5000` (Flask dev server, debug=True)
- App segura: `http://127.0.0.1:5001` (Flask, debug=False)
- OWASP ZAP: contenedor `ghcr.io/zaproxy/zaproxy:stable`
- Python 3.13 / Flask 3.x / Werkzeug 3.x

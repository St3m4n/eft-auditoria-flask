# Plan de Seguridad — SecureDev

Políticas y procedimientos para prevenir futuras vulnerabilidades en el ciclo de
vida del desarrollo de software (SDLC).

## 1. Objetivo y alcance
Establecer controles técnicos y organizativos que mantengan el nivel de seguridad
alcanzado tras la auditoría y eviten la reaparición de debilidades. Aplica a todo
el código, dependencias e infraestructura de despliegue de la aplicación web.

## 2. Políticas de desarrollo seguro
- **Validación y saneamiento de entradas:** toda entrada externa se valida en tipo,
  longitud y formato antes de usarse. Las consultas a base de datos usan siempre
  parámetros; queda prohibida la construcción de SQL por concatenación.
- **Gestión de credenciales:** las contraseñas se almacenan con algoritmos de
  hashing con sal y costo configurable (PBKDF2/bcrypt/argon2 vía Werkzeug). Nunca
  en texto plano ni con hashes rápidos (MD5/SHA sin sal).
- **Secretos fuera del código:** claves, tokens y cadenas de conexión se gestionan
  por variables de entorno o un gestor de secretos; nunca se versionan.
- **Control de acceso:** verificación de autenticación y de rol en cada recurso
  protegido (principio de mínimo privilegio).
- **Protección de sesión:** cookies con `HttpOnly`, `Secure` y `SameSite`; expiración
  de sesión y función de cierre de sesión.
- **Protección CSRF:** token anti-CSRF en todos los formularios que modifican estado.
- **Cabeceras de seguridad:** CSP, X-Content-Type-Options, X-Frame-Options,
  Referrer-Policy y Permissions-Policy en todas las respuestas.
- **Configuración de entorno:** `debug` deshabilitado en despliegues; uso de un
  servidor WSGI de producción (gunicorn/waitress) detrás de HTTPS.

## 3. Procedimientos de prueba y automatización (DevSecOps)
Pipeline en GitHub Actions ejecutado en cada *push* y *pull request*:
1. **Pruebas de seguridad (pytest):** verifican la no-regresión de cada mitigación.
2. **SAST (Bandit):** análisis estático del código; el *build* falla ante hallazgos
   de severidad media o superior en el código de producción.
3. **SCA (pip-audit + Dependabot):** auditoría de dependencias contra la base NVD y
   actualizaciones automáticas semanales por *pull request*.
4. **DAST (OWASP ZAP):** escaneo dinámico de la aplicación en ejecución.

Política de ramas: *pull request* obligatorio con revisión y pipeline en verde
antes de integrar a `main`.

## 4. Monitoreo y detección
- **Registro de eventos de seguridad:** inicios de sesión exitosos y fallidos,
  bloqueos por *rate limiting*, accesos denegados y creación de contenido quedan
  registrados con marca de tiempo e IP.
- **Métricas y alertas:** exposición de métricas (p. ej. tasa de 401/403/429) hacia
  un sistema de monitoreo (Prometheus/Grafana) con alertas ante picos de intentos
  fallidos o errores 5xx.
- **Limitación de tasa:** control anti fuerza bruta y anti abuso en endpoints
  sensibles.

## 5. Respuesta a incidentes
1. **Detección:** alerta automática o reporte manual.
2. **Contención:** bloqueo de IP/cuenta, revocación de sesiones, rotación de la
   clave secreta si se sospecha compromiso.
3. **Erradicación:** corrección de la causa raíz y despliegue del *fix* por el
   pipeline.
4. **Recuperación:** restauración del servicio y verificación con los escaneos.
5. **Lecciones aprendidas:** postmortem y actualización de pruebas/controles.

## 6. Revisión periódica
Auditoría de seguridad trimestral, revisión de dependencias semanal (Dependabot) y
reentrenamiento del equipo en prácticas de codificación segura (OWASP Top 10).

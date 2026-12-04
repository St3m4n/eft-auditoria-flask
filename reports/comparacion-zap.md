# Comparacion OWASP ZAP (escaneo completo activo)

| Alerta | Antes | Despues |
|---|---|---|
| Absence of Anti-CSRF Tokens | Medium | - |
| Anti-CSRF Tokens Check | Medium | - |
| Authentication Request Identified | Informational | Informational |
| CSP: Failure to Define Directive with No Fallback | - | Medium |
| Content Security Policy (CSP) Header Not Set | Medium | - |
| Cookie Slack Detector | Low | Informational |
| Cross-Origin-Embedder-Policy Header Missing or Invalid | Low | Low |
| Cross-Origin-Opener-Policy Header Missing or Invalid | Low | Low |
| Cross-Origin-Resource-Policy Header Missing or Invalid | Low | Low |
| HTTP Only Site | Medium | Medium |
| Missing Anti-clickjacking Header | Medium | - |
| Permissions Policy Header Not Set | Low | - |
| SQL Injection | High | - |
| Server Leaks Version Information via "Server" HTTP Response Header Field | Low | Low |
| Session Management Response Identified | - | Informational |
| Storable and Cacheable Content | Informational | Informational |
| Sub Resource Integrity Attribute Missing | Medium | Medium |
| User Agent Fuzzer | - | Informational |
| User Controllable HTML Element Attribute (Potential XSS) | - | Informational |
| X-Content-Type-Options Header Missing | Low | - |

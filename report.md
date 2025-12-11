# Reporte de ScopeHunter

> **Análisis de Candidatos Hall of Fame**

| Rango | Objetivo | Puntuación | Mayor Riesgo |
|-------|----------|------------|--------------|
| 1 | https://www.vidalibarraquer.net | 4.5 | Falta CSP |

---

## Hallazgos Detallados

### Objetivo: https://www.vidalibarraquer.net
**Dominio**: www.vidalibarraquer.net | **Puntuación**: 4.5/10

**Stack Tecnológico**:
- Generador: Joomla! - Open Source Content Management
- CMS: Joomla
- Servidor: Apache/2.4.25 (Debian)

**Endpoints Interesantes (Descubrimiento)**:
- Encontrado /sitemap.xml (200 OK)
- Encontrado /robots.txt (200 OK)

**Vulnerabilidades y Problemas**:
- 🟠 Falta CSP
- 🟠 Falta X-Frame-Options (Riesgo de Clickjacking)
- 🟠 Falta X-Content-Type-Options

---

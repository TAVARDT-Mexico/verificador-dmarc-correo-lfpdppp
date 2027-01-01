<p align="center">
  <a href="https://ag.tavardt.com/mx/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditor DMARC, SPF & DKIM (LFPDPPP & Anti-Phishing)

[![CI](https://github.com/TAVARDT-Mexico/verificador-dmarc-correo-lfpdppp/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-Mexico/verificador-dmarc-correo-lfpdppp/actions/workflows/ci.yml)
[![TAVARDT Diagnóstico Web](https://img.shields.io/badge/TAVARDT-Diagn%C3%B3stico%20Web-1e00ff.svg)](https://tools.tavardt.com/mx/verificador-dmarc-correo/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

LFPDPPP (Art. 19: medidas de seguridad técnicas) y protección anti-spoofing/BEC para dominios corporativos en México.

***

## 1. Alcance Técnico y Anti-Suplantación

Audita `v=DMARC1` (`p=reject`/`quarantine`/`rua`), `v=spf1` (`-all`) y clave pública `DKIM` vía DNS-over-HTTPS sin dependencias externas.

***

## 2. Uso Rápido (CLI Sin Dependencias)

```bash
python guardian.py su-dominio.com.mx
python guardian.py su-dominio.com.mx --selector google --markdown --strict
```

```text
============================================================================
  TAVARDT: Auditor DMARC, SPF & DKIM (LFPDPPP & Anti-Phishing)
============================================================================
  Dominio: su-dominio.com.mx
  Puntuación:  [####################] 100/100 (Nota A+)
  Estado: PROTEGIDO (>= 80)
============================================================================
```

***

## 3. Automatización en GitHub Actions (CI/CD)

```yaml
name: DMARC & SPF Audit
on: [push, pull_request]

jobs:
  email-auth:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-Mexico/verificador-dmarc-correo-lfpdppp@v1
        with:
          target: su-dominio.com.mx
          selector: "google"
          strict: "true"
          format: "markdown"
```

***

## 4. Pruebas Automatizadas

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Preguntas Frecuentes (FAQ Legal y Técnico)

### 1. ¿Cómo protege DMARC `p=reject` a las empresas en México?

Evita la suplantación del dominio corporativo en ataques de phishing y fraude de transferencias (BEC), protegiendo la entregabilidad.

### 2. ¿Por qué es crítico evitar `+all` en SPF?

`+all` permite que cualquier servidor en Internet envíe correos usando su dominio.

### 3. ¿Necesita librerías externas de Python?

No. Funciona con DNS-over-HTTPS usando únicamente la librería estándar de Python.

### 4. ¿Cómo validar DKIM de Google Workspace o Microsoft 365?

Use `--selector google` o `--selector selector1`.

### 5. ¿Puedo integrarlo en GitHub Actions?

Sí, activando `strict: "true"` para bloquear despliegues con puntuación menor a 80/100.

***

## Enlaces Útiles

* **Verificador Web Gratuito:** https://tools.tavardt.com/mx/verificador-dmarc-correo/
* **Portal Corporativo:** https://ag.tavardt.com/mx/
* **Contacto Técnico:** https://ag.tavardt.com/mx/contacto/

***

## Licencia

Distribuido bajo la Licencia MIT. Consulte [LICENSE](LICENSE).

© 2027 TAVARDT. Todos los derechos reservados.

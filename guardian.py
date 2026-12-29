#!/usr/bin/env python3
import json
import ssl
import subprocess
import sys
import urllib.request
from urllib.parse import urlparse

TOOL_URL = "https://tools.tavardt.com/mx/verificador-dmarc-correo/"
PORTAL_URL = "https://ag.tavardt.com/mx/"
STR = {
    "usage": "Uso: python guardian.py <dominio> [--selector google] [--json] [--markdown] [--strict]",
    "title": "TAVARDT: Auditor DMARC, SPF & DKIM ({norm_short})",
    "target": "Dominio",
    "score": "Puntuación",
    "grade": "Nota",
    "status": "Estado",
    "ok": "PROTEGIDO (>= 80)",
    "fail": "RIESGO DE SUPLANTACIÓN (< 80)",
    "rec_h": "Recomendaciones",
    "rec_ok": "Autenticación de correo configurada con estándar defensivo.",
    "web_lbl": "Verificación completa online",
    "support_lbl": "Soporte corporativo y ciberdefensa",
    "md_title": "Auditoría DMARC, SPF & DKIM ({norm_short})",
    "col_proto": "Protocolo",
    "col_status": "Estado",
    "col_detail": "Registro / Detalle",
    "gen_by": "Generado por",
    "not_found": "No encontrado",
    "dmarc_missing": "Registro DMARC no encontrado. Dominio vulnerable a suplantación.",
    "dmarc_quar": "Política p=quarantine activa. Evolucione a p=reject para bloqueo total.",
    "dmarc_none": "Política p=none (solo monitoreo). Eleve a p=quarantine o p=reject.",
    "dmarc_rua": "Etiqueta rua (informes agregados) ausente en el registro DMARC.",
    "spf_missing": "Registro SPF no encontrado.",
    "spf_soft": "Calificador ~all (softfail). Se recomienda migrar a -all (hardfail).",
    "spf_neut": "Calificador ?all (neutro). Cambie a -all.",
    "spf_plus": "CRÍTICO: +all autoriza a cualquier servidor en Internet a enviar en su nombre.",
    "dkim_missing": "Clave DKIM no encontrada para el selector \"{sel}\".",
    "act_target": "Dominio o URL para auditar registros DMARC, SPF y DKIM",
    "act_sel": "Selector DKIM a comprobar (ej.: google, selector1, default)",
    "act_strict": "Fallar el workflow si la puntuación es menor a 80",
    "act_fmt": "Formato de salida: scorecard, markdown o json",
    "act_rep": "Informe generado por la auditoría",
    "r_h1": "Auditor DMARC, SPF & DKIM ({norm_short})",
    "r_s1": "1. Alcance Técnico y Anti-Suplantación",
    "r_s1_p": "Audita `v=DMARC1` (`p=reject`/`quarantine`/`rua`), `v=spf1` (`-all`) y clave pública `DKIM` vía DNS-over-HTTPS sin dependencias externas.",
    "r_s2": "2. Uso Rápido (CLI Sin Dependencias)",
    "r_s3": "3. Automatización en GitHub Actions (CI/CD)",
    "r_s4": "4. Pruebas Automatizadas",
    "r_s5": "5. Preguntas Frecuentes (FAQ Legal y Técnico)",
    "r_links": "Enlaces Útiles",
    "r_l_tool": "Verificador Web Gratuito",
    "r_l_portal": "Portal Corporativo",
    "r_l_contact": "Contacto Técnico",
    "r_lic": "Licencia",
    "r_lic_p": "Distribuido bajo la Licencia MIT. Consulte [LICENSE](LICENSE).",
    "badge_lbl": "Diagnóstico Web",
    "badge_url": "Diagn%C3%B3stico%20Web"
}


def normalize_domain(raw_input):
    val = str(raw_input or "").strip().lower()
    if "://" in val:
        val = urlparse(val).hostname or val
    val = val.split("/")[0].split(":")[0].strip(".")
    return val


def grade_from_score(score):
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def query_txt_records(domain):
    records = []
    try:
        ctx = ssl.create_default_context()
        url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=TXT"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "TAVARDT-DMARC-Guardian/2.0"})
        with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            for a in data.get("Answer", []):
                val = a.get("data", "").strip('"')
                if val:
                    records.append(val)
    except Exception:
        pass

    if records:
        return records

    try:
        proc = subprocess.run(["nslookup", "-type=TXT", domain], capture_output=True, timeout=5)
        raw = proc.stdout.decode("latin1", errors="ignore")
        for line in raw.splitlines():
            line_str = line.strip()
            if "text =" in line_str:
                records.append(line_str.split("text =", 1)[1].strip().strip('"'))
            elif line_str.startswith('"') and line_str.endswith('"'):
                records.append(line_str.strip('"'))
    except Exception:
        pass

    return records


def parse_dmarc(records):
    for r in records:
        if "v=DMARC1" in r:
            tags = {}
            for part in r.split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    tags[k.strip().lower()] = v.strip()
            return {"raw": r, "tags": tags}
    return None


def parse_spf(records):
    for r in records:
        if r.startswith("v=spf1") or "v=spf1 " in r:
            parts = r.split()
            qual = "none"
            for p in parts:
                if p in ("-all", "~all", "?all", "+all"):
                    qual = p
            return {"raw": r, "parts": parts, "qualifier": qual}
    return None


def check_dkim(domain, selector):
    query = f"{selector}._domainkey.{domain}"
    records = query_txt_records(query)
    for r in records:
        if "v=DKIM1" in r or "p=" in r:
            return {"found": True, "raw": r, "query": query}
    return {"found": False, "raw": None, "query": query}


def evaluate(domain, dmarc, spf, dkim, selector="google"):
    score = 0
    recs = []

    if not dmarc:
        recs.append(STR["dmarc_missing"])
    else:
        tags = dmarc.get("tags", {})
        p = tags.get("p", "").lower()
        if p == "reject":
            score += 45
        elif p == "quarantine":
            score += 35
            recs.append(STR["dmarc_quar"])
        else:
            score += 15
            recs.append(STR["dmarc_none"])

        if "rua" in tags:
            score += 10
        else:
            recs.append(STR["dmarc_rua"])

    if not spf:
        recs.append(STR["spf_missing"])
    else:
        qual = spf.get("qualifier", "")
        if qual == "-all":
            score += 30
        elif qual == "~all":
            score += 20
            recs.append(STR["spf_soft"])
        elif qual == "?all":
            score += 10
            recs.append(STR["spf_neut"])
        elif qual == "+all":
            recs.append(STR["spf_plus"])
        else:
            score += 10

    if dkim and dkim.get("found"):
        score += 15
    else:
        recs.append(STR["dkim_missing"].format(sel=selector))

    compliant = score >= 80
    return {
        "domain": domain,
        "score": score,
        "grade": grade_from_score(score),
        "compliant": compliant,
        "status": STR["ok"] if compliant else STR["fail"],
        "dmarc": dmarc,
        "spf": spf,
        "dkim": dkim,
        "recommendations": recs if recs else [STR["rec_ok"]],
    }


def audit_domain(raw_target, selector="google"):
    domain = normalize_domain(raw_target)
    dmarc = parse_dmarc(query_txt_records(f"_dmarc.{domain}"))
    spf = parse_spf(query_txt_records(domain))
    dkim = check_dkim(domain, selector)
    return evaluate(domain, dmarc, spf, dkim, selector)


def format_markdown(report):
    dmarc_str = report["dmarc"]["raw"] if report["dmarc"] else STR["not_found"]
    spf_str = report["spf"]["raw"] if report["spf"] else STR["not_found"]
    dkim_str = report["dkim"]["query"] if (report["dkim"] and report["dkim"].get("found")) else STR["not_found"]
    lines = [
        f"### Auditoría DMARC, SPF & DKIM (LFPDPPP & Anti-Phishing): {report['domain']}",
        "",
        f"**{STR['score']}:** `{report['score']}/100` (**{STR['grade']} {report['grade']}**) | **{STR['status']}:** `{report['status']}`",
        "",
        f"| {STR['col_proto']} | {STR['col_status']} | {STR['col_detail']} |",
        "| :--- | :---: | :--- |",
        f"| DMARC | {'OK' if report['dmarc'] else 'FAIL'} | `{dmarc_str}` |",
        f"| SPF | {'OK' if report['spf'] else 'FAIL'} | `{spf_str}` |",
        f"| DKIM | {'OK' if (report['dkim'] and report['dkim'].get('found')) else 'FAIL'} | `{dkim_str}` |",
        "",
        f"> {STR['gen_by']} `https://github.com/TAVARDT-Mexico/verificador-dmarc-correo-lfpdppp` | {STR['web_lbl']}: {TOOL_URL}",
    ]
    return "\n".join(lines)


def print_scorecard(report):
    filled = round(report["score"] / 5)
    bar = "#" * filled + "-" * (20 - filled)
    print("")
    print("============================================================================")
    print("  TAVARDT: Auditor DMARC, SPF & DKIM (LFPDPPP & Anti-Phishing)")
    print("============================================================================")
    print(f"  {STR['target']}: {report['domain']}")
    print(f"  {STR['score']}:  [{bar}] {report['score']}/100 ({STR['grade']} {report['grade']})")
    print(f"  {STR['status']}: {report['status']}")
    print("----------------------------------------------------------------------------")
    print(f"  DMARC: {report['dmarc']['raw'] if report['dmarc'] else STR['not_found']}")
    print(f"  SPF:   {report['spf']['raw'] if report['spf'] else STR['not_found']}")
    print(f"  DKIM:  {report['dkim']['query'] if (report['dkim'] and report['dkim'].get('found')) else STR['not_found']}")
    print("----------------------------------------------------------------------------")
    print(f"  {STR['rec_h']}:")
    for rec in report["recommendations"]:
        print(f"    * {rec}")
    print(f"  {STR['web_lbl']}: {TOOL_URL}")
    print(f"  {STR['support_lbl']}: {PORTAL_URL}")
    print("============================================================================")
    print("")


def main():
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        print(STR["usage"])
        sys.exit(0)

    selector = "google"
    target = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--selector", "-s") and i + 1 < len(args):
            selector = args[i + 1]
            i += 2
            continue
        if not a.startswith("-") and target is None:
            target = a
        i += 1

    if not target:
        print(STR["usage"])
        sys.exit(1)

    report = audit_domain(target, selector=selector)
    if "--json" in args:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif "--markdown" in args:
        print(format_markdown(report))
    else:
        print_scorecard(report)

    if "--strict" in args and not report["compliant"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

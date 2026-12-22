#!/usr/bin/env python3
"""Construit le site veille-cti à partir des données NON FIABLES de la branche `donnees`.

Exécuté par le robot de publication (code de `main`, seul autorisé à déployer GitHub Pages).
Tout est validé puis régénéré ici : aucune page écrite par la tâche ou un robot n'est publiée telle quelle.

Usage :
  python3 scripts/build.py --donnees DOSSIER --sortie _site [--notes _notes]
  python3 scripts/build.py --donnees DOSSIER --verifier data/2026-12-03.json   (contrôle seul, utilisé par la tâche)
Entrées : DOSSIER/data/AAAA-MM-JJ[-HHMM].json, DOSSIER/critique/items.json, DOSSIER/critique/archive/*.json
Sorties : site complet dans --sortie ; notes Obsidian neutralisées dans --notes.
"""
import argparse, hashlib, json, re, html, pathlib, datetime, shutil, sys
from html.parser import HTMLParser
from email.utils import format_datetime
from zoneinfo import ZoneInfo

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = "https://theophanelg.github.io/veille-cti/"
PARIS = ZoneInfo("Europe/Paris")
NIV = ["Faible", "Modéré", "Élevé", "Critique"]
PRIO = {1: "🔴 P1", 2: "🟠 P2", 3: "⚪ P3"}
CONF = {0: "N/A", 1: "faible", 2: "moyenne", 3: "élevée"}
e = lambda s: html.escape(str(s if s is not None else ""), quote=True)


def ttp_url(t):
    return "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"


URL_OK = re.compile(r"^https?://[^\s\"'<>`]+$")


def safe_url(u):
    """N'accepte que des liens http(s) sans caractère dangereux (bloque javascript:, data:, etc.)."""
    u = str(u or "").strip()
    return u if URL_OK.match(u) else ""


def src_html(lst):
    return " · ".join(f'<a href="{e(safe_url(s.get("u")))}">{e(s["t"])}</a>' if safe_url(s.get("u")) else e(s["t"]) for s in lst or [])


def md_text(s):
    return str(s).replace("[", "(").replace("]", ")")


def src_md(lst):
    return " · ".join(f'[{md_text(s["t"])}]({safe_url(s.get("u"))})' if safe_url(s.get("u")) else md_text(s["t"]) for s in lst or [])


SCHEMA = {
    "": {"date", "periode", "niveau", "justification", "bluf", "vulns", "alertes", "menaces", "ransomware", "fuites",
         "iocs", "regl", "concepts", "lab", "consultees", "indispo",
         "environnement", "suivi", "echeances", "en_bref", "semaine", "ale_nouvelles", "corrections", "a_venir"},
    "bluf": {"p", "sujet", "texte"},
    "vulns": {"prio", "cves", "titre", "produit", "type", "cvss", "cvssv", "epss", "pct", "kev", "poc", "exploit", "correctif",
              "statut", "statut_source", "contournement", "quoi", "comment", "pourquoi", "detection", "remediation", "resume", "sources"},
    "menaces": {"titre", "quoi", "comment", "pourquoi", "acteur", "confiance", "ttps", "sources"},
    "ransomware": {"victimes", "tendance", "groupes"},
    "victimes": {"victime", "groupe", "secteur", "date", "statut", "verif", "note"},
    "fuites": {"victime", "pays", "volume", "donnees", "statut", "verif", "source"},
    "iocs": {"type", "valeur", "contexte", "source"},
    "concepts": {"terme", "definition", "fonctionnement", "dans_actu"},
    "lab": {"concept", "piste"},  # ancien format (bulletins jusqu'au 02/12/2026), affiché sans la piste
    "environnement": {"systeme", "titre", "action", "source"},
    "suivi": {"sujet", "nouveau", "source"},
    "corrections": {"sujet", "correction", "source"},
    "a_venir": {"date", "produit", "annonce", "action", "source"},
    "echeances": {"cve", "produit", "echeance"},
    "en_bref": {"texte", "source"},
    "semaine": {"points", "tendance"},
    "sources": {"t", "u"},
    "source": {"t", "u"},
}
NOUVEAU_FORMAT = "2026-12-03"  # plafonds de longueur appliqués à partir de cette date
PLAFONDS = {"bluf": (3, 5), "en_bref": (0, 8), "environnement": (0, 6), "suivi": (0, 5), "concepts": (3, 5),
            "menaces": (0, 8), "iocs": (0, 10), "echeances": (0, 15), "regl": (0, 4),
            "corrections": (0, 5), "a_venir": (0, 5)}
STATUTS = {"confirmee": "Confirmée", "signalee": "Signalée, non confirmée", "scans": "Scans observés",
           "poc": "PoC public", "aucune": "Aucune connue"}
DANGER = re.compile(r"<\s*/|<\s*(script|iframe|img|svg|object|embed|style|link|meta|a|form|input|base)\b|javascript:|vbscript:|data:text|\bon[a-z]+\s*=|"
                    r"`{3}|obsidian:|<%|\[\[|dataviewjs", re.I)  # {{ }} reste permis (syntaxe citée dans les articles), neutralisé dans les notes
POC_REPO = re.compile(r"^https?://(www\.)?github\.com/(?!advisories/|nomi-sec/PoC-in-GitHub)[^/]+/[^/?#]*(cve-\d|poc|exploit|rce)", re.I)
CVE_OK = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def concepts_of(d):
    """Nouveau format « concepts » ; les anciens bulletins (« lab ») n'affichent que la définition, sans piste de lab."""
    if d.get("concepts"):
        return d["concepts"]
    if d.get("lab", {}).get("concept"):
        return [{"terme": "Concept du jour", "definition": d["lab"]["concept"]}]
    return []


def validate(d, where="bulletin"):
    """Contrôle strict : clés connues seulement, texte sans HTML actif, liens http(s) uniquement, longueurs bornées.
    Protège le site si la tâche du matin était manipulée par un contenu piégé (injection de prompt)."""
    errs = []

    def walk(x, key, path):
        if isinstance(x, dict):
            allowed = SCHEMA.get(key)
            if allowed is not None:
                extra = set(x) - allowed
                if extra:
                    errs.append(f"{path} : clé(s) inattendue(s) {sorted(extra)}")
            for k, v in x.items():
                if k == "u" and v and not safe_url(v):
                    errs.append(f"{path}.u : lien refusé ({str(v)[:60]})")
                if k == "u" and v and POC_REPO.search(str(v)):
                    errs.append(f"{path}.u : lien direct vers un dépôt de PoC refusé (risque de malware) ({str(v)[:60]})")
                if k == "cves" and isinstance(v, list) and not all(isinstance(c, str) and CVE_OK.match(c) for c in v):
                    errs.append(f"{path}.cves : identifiant CVE invalide")
                walk(v, k, f"{path}.{k}")
        elif isinstance(x, list):
            for i, v in enumerate(x):
                walk(v, key, f"{path}[{i}]")
        elif isinstance(x, str):
            if DANGER.search(x):
                errs.append(f"{path} : contenu HTML ou script refusé")
            if len(x) > 1500:
                errs.append(f"{path} : texte trop long ({len(x)} caractères)")

    for k in ["date", "periode", "justification", "bluf", "vulns", "menaces", "ransomware", "fuites"]:
        if k not in d:
            errs.append(f"clé manquante : {k}")
    if "niveau" in d and (not isinstance(d["niveau"], int) or not 0 <= d["niveau"] <= 3):
        errs.append("niveau doit être un entier de 0 à 3 (il est de toute façon recalculé)")
    if where[:10] >= NOUVEAU_FORMAT:
        for k, (lo, hi) in PLAFONDS.items():
            n = len(d.get(k) or [])
            if (d.get(k) is not None or lo) and not lo <= n <= hi:
                errs.append(f"{k} : {n} élément(s), attendu de {lo} à {hi}")
        for i, v in enumerate(d.get("vulns", [])):
            if v.get("statut") is not None and v["statut"] not in STATUTS:
                errs.append(f"vulns[{i}].statut : « {v['statut']} » inconnu, attendu : {', '.join(STATUTS)}")
        n_p1 = sum(1 for v in d.get("vulns", []) if v.get("quoi"))
        if n_p1 > 5:
            errs.append(f"vulns : {n_p1} fiches détaillées (P1), 5 maximum — passe les autres en résumé ou dans en_bref")
    walk(d, "", where)
    if errs:
        raise SystemExit("Bulletin refusé :\n- " + "\n- ".join(errs[:20]))


# ---------- calculs automatiques (non écrits par la tâche) ----------
EDGE = ["fortinet", "fortigate", "fortios", "fortiweb", "fortimanager", "ivanti", "citrix", "netscaler", "palo alto", "pan-os",
        "globalprotect", "f5", "big-ip", "sonicwall", "vcenter", "esxi", "juniper", "check point", "zyxel", "sophos",
        "watchguard", "barracuda", "moveit", "screenconnect", "exchange", "sharepoint", "confluence", "expressway", "cisco asa",
        "openssh", "veeam", "beyondtrust", "gitlab", "jenkins", "crushftp", "citrix adc"]
REGLES = ["Faible : aucune vulnérabilité P1 ou P2 ni incident visant la France",
          "Modéré : vulnérabilités P2 ou incidents visant la France, sans faille P1",
          "Élevé : au moins une vulnérabilité P1 (exploitée, ou critique avec PoC public)",
          "Critique : nouvelle alerte CERT-FR, ou faille exploitée (KEV) sur un équipement exposé à Internet"]


def edge_hit(v):
    t = (v.get("produit", "") + " " + v.get("titre", "")).lower()
    return next((w for w in EDGE if re.search(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", t)), None)


def compute_level(d):
    """Niveau de menace déterminé par des règles fixes, pour qu'il discrimine vraiment les journées."""
    p1 = [v for v in d["vulns"] if v.get("prio") == 1]
    if d.get("ale_nouvelles"):
        return 3, f"Critique : nouvelle alerte CERT-FR ({', '.join(d['ale_nouvelles'][:3])})"
    for v in p1:
        expl = v.get("kev") or v.get("statut") == "confirmee" or str(v.get("exploit", "")).lower().startswith("oui")
        if v.get("kev") and expl and edge_hit(v):
            nom = re.split(r"\s(?:v?\d|<|≤|jusqu|avant|before)", v["produit"])[0].strip(" ,;:(")[:50]
            return 3, f"Critique : faille exploitée (KEV) sur un équipement exposé à Internet ({nom})"
    if p1:
        return 2, f"Élevé : {len(p1)} vulnérabilité(s) P1 (exploitée, ou critique avec PoC public)"
    fr = [r for r in d["ransomware"].get("victimes", [])] + [f for f in d["fuites"] if f.get("pays") == "FR"]
    if any(v.get("prio") == 2 for v in d["vulns"]) or fr:
        return 1, "Modéré : vulnérabilités P2 ou incidents visant la France, sans faille P1"
    return 0, REGLES[0]


def week_stats(day, items):
    """Statistiques des 7 jours précédents pour la synthèse du lundi."""
    y, m, j = map(int, day[:10].split("-"))
    start = (datetime.date(y, m, j) - datetime.timedelta(days=7)).isoformat()
    prev = sorted([(dd, x) for dd, x in items if start <= dd[:10] < day[:10]])
    grp, cves, kev = {}, {}, set()
    for _, x in prev:
        for g, n in x["ransomware"].get("groupes", []) or []:
            grp[g] = grp.get(g, 0) + n
        for v in x["vulns"]:
            for c in v["cves"]:
                cves[c] = cves.get(c, 0) + 1
                if v.get("kev"):
                    kev.add(c)
    return {"jours": [{"id": dd, "niveau": x["niveau"]} for dd, x in prev],
            "p1": sum(1 for _, x in prev for v in x["vulns"] if v.get("prio") == 1),
            "kev": len(kev), "victimes_fr": sum(len(x["ransomware"].get("victimes", [])) for _, x in prev),
            "groupes": sorted(grp.items(), key=lambda g: -g[1])[:5],
            "cves": [c for c, n in sorted(cves.items(), key=lambda c: -c[1]) if n > 1][:5]}


def reading_minutes(d):
    words = len(re.sub(r"<[^>]+>", " ", fragment(d)).split())
    return max(1, round(words / 200))


class _Clean(HTMLParser):
    """Liste blanche stricte : quelques balises de mise en forme, liens http(s) seulement, aucun attribut d'événement."""
    OK = {"p", "br", "strong", "em", "small", "h3", "blockquote", "code", "ul", "li", "a"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "iframe", "object", "svg", "template"):
            self.skip += 1
        elif tag in self.OK and not self.skip:
            href = safe_url(dict(attrs).get("href")) if tag == "a" else ""
            self.out.append(f'<a href="{e(href)}">' if tag == "a" and href else ("<a>" if tag == "a" else f"<{tag}>"))

    def handle_endtag(self, tag):
        if tag in ("script", "style", "iframe", "object", "svg", "template"):
            self.skip = max(0, self.skip - 1)
        elif tag in self.OK and tag != "br" and not self.skip:
            self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(e(data))


def clean_html(s):
    c = _Clean()
    c.feed(str(s or ""))
    c.close()
    return "".join(c.out)


def clean_alert(it, crit_mod):
    """Alerte CVE prête à publier : HTML régénéré depuis les données structurées, sinon assaini ; liens filtrés."""
    it = dict(it)
    if it.get("data") and crit_mod:
        try:
            if it.get("produit"):
                it["produit"] = crit_mod.tidy_name(it["produit"])
            if it.get("kind") in crit_mod.KIND_TAG and it.get("niveau") in ("rouge", "orange") and it.get("cves"):
                it["title"] = crit_mod.title_of(it)
            it["html"] = crit_mod.render(it)
        except Exception:  # noqa: BLE001
            it["html"] = clean_html(it.get("html"))
    else:
        it["html"] = clean_html(it.get("html"))
    if crit_mod and it.get("kind") in getattr(crit_mod, "KIND_TAG", {}):
        try:
            it["statut"], it["correctif"] = crit_mod.statut_of(it), crit_mod.correctif_of(it)
        except Exception:  # noqa: BLE001
            pass
    it["link"] = safe_url(it.get("link")) or BASE
    if it.get("source_url"):
        it["source_url"] = safe_url(it["source_url"])
    it["cves"] = [c for c in it.get("cves", []) if isinstance(c, str) and CVE_OK.match(c)]
    return it


# ---------- page HTML (modèle + données) ----------
def page(d, tpl):
    data = json.dumps(d, ensure_ascii=False, indent=1)
    return re.sub(r'(<script id="data" type="application/json">).*?(</script>)',
                  lambda m: m.group(1) + "\n" + data + "\n" + m.group(2), tpl, count=1, flags=re.S)


# ---------- fragment HTML statique pour les lecteurs RSS ----------
LVL_EMO = ["🟢", "🟡", "🟠", "🔴"]
MOIS = ["janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."]
JOURS = ["lun.", "mar.", "mer.", "jeu.", "ven.", "sam.", "dim."]


def short_title(day, d):
    y, m, j = map(int, day[:10].split("-"))
    dt = datetime.date(y, m, j)
    hm = day[11:15]
    when = f"{JOURS[dt.weekday()]} {j} {MOIS[m - 1]}" + (f" ({hm[:2]}h{hm[2:]})" if hm else "")
    sujets = [re.sub(r"\s*\(.*?\)", "", b["sujet"]).split(",")[0].strip() for b in d["bluf"][:3]]
    return f'{LVL_EMO[d["niveau"]]} {NIV[d["niveau"]]} · {when} — {", ".join(sujets)}'


def fragment(d, day=""):
    """HTML simple et aéré pour les lecteurs RSS (NetNewsWire, Obsidian…) : pas de CSS, balises sémantiques."""
    lien = f"{BASE}#{day}" if day else BASE
    o = [f'<p><strong>{LVL_EMO[d["niveau"]]} Niveau {NIV[d["niveau"]]}</strong> — {e(d["justification"])}</p>',
         f'<p><small>TLP:CLEAR · {e(d["periode"])}'
         f'{" · lecture ~" + str(d.get("calc", {}).get("lecture")) + " min" if d.get("calc", {}).get("lecture") else ""}'
         f'{"<br>Règle : " + e(d.get("calc", {}).get("regle")) if d.get("calc", {}).get("regle") else ""}'
         f'<br><a href="{lien}">Ouvrir dans l\'interface →</a></small></p>',
         "<h2>L'essentiel</h2><ul>"]
    o += [f'<li>{PRIO.get(b["p"], "")[:2]} <strong>{e(b["sujet"])}</strong> — {e(b["texte"])}</li>' for b in d["bluf"]]
    o.append("</ul>")
    if d.get("a_venir"):
        o.append("<h2>📅 À venir</h2><ul>" + "".join(
            f'<li><strong>{e(x["date"])} — {e(x["produit"])}</strong> : {e(x["annonce"])}'
            f'{" <em>" + e(x["action"]) + "</em>" if x.get("action") else ""}{" · " + src_html([x["source"]]) if x.get("source") else ""}</li>'
            for x in d["a_venir"]) + "</ul>")
    if d.get("corrections"):
        o.append("<h2>✏️ Corrections</h2><ul>" + "".join(
            f'<li><strong>{e(x["sujet"])}</strong> — {e(x["correction"])}{" · " + src_html([x["source"]]) if x.get("source") else ""}</li>'
            for x in d["corrections"]) + "</ul>")
    sem = d.get("semaine")
    if sem:
        st = d.get("calc", {}).get("semaine", {})
        o.append("<hr><h2>La semaine écoulée</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in sem.get("points", [])) + "</ul>")
        if sem.get("tendance"):
            o.append(f'<p><em>{e(sem["tendance"])}</em></p>')
        if st:
            niv = " ".join(LVL_EMO[j["niveau"]] for j in st.get("jours", []))
            g = ", ".join(f"{a} ({b})" for a, b in st.get("groupes", []))
            o.append(f'<p><small>Niveaux des 7 jours : {niv} · {st.get("p1", 0)} failles P1 · {st.get("kev", 0)} CVE au KEV · '
                     f'{st.get("victimes_fr", 0)} victimes ransomware FR{" · groupes : " + e(g) if g else ""}'
                     f'{" · CVE récurrentes : " + e(", ".join(st["cves"])) if st.get("cves") else ""}</small></p>')
    if d.get("environnement"):
        o.append("<hr><h2>Postes de travail</h2><ul>")
        o += [f'<li><strong>{e(x["systeme"])}</strong> — {e(x["titre"])}. {e(x.get("action", ""))}'
              f'{" · " + src_html([x["source"]]) if x.get("source") else ""}</li>' for x in d["environnement"]]
        o.append("</ul>")

    if d["vulns"]:
        o.append("<hr><h2>Vulnérabilités</h2>")
        if d.get("alertes"):
            o.append(f'<p><em>{e(d["alertes"])}</em></p>')
    for v in d["vulns"]:
        o.append(f'<h3>{PRIO.get(v["prio"], "")} · {e(v["titre"])}</h3>')
        ids = ", ".join(f'<a href="https://nvd.nist.gov/vuln/detail/{e(c)}">{e(c)}</a>' for c in v["cves"]) or "Pas de CVE"
        expl = (e(STATUTS[v["statut"]]) + (f' ({e(v["statut_source"])})' if v.get("statut_source") else "")) if v.get("statut") in STATUTS \
            else "oui" if str(v.get("exploit", "")).lower().startswith("oui") else e(v.get("exploit", "N/A"))
        o.append(f'<p>{ids}<br><strong>CVSS</strong> {e(v["cvss"])} · <strong>EPSS</strong> {e(v["epss"])} · '
                 f'<strong>KEV</strong> {"oui" if v.get("kev") else "non"}<br><strong>Exploitée</strong> : {expl} · '
                 f'<strong>PoC</strong> : {e(v["poc"])}</p>')
        if v.get("quoi"):
            o.append(f'<p><strong>Quoi.</strong> {e(v["quoi"])}</p>')
            o.append(f'<p><strong>Comment.</strong> {e(v["comment"])}</p>')
            o.append(f'<p><strong>Pourquoi c\'est important.</strong> {e(v["pourquoi"])}</p>')
            o.append(f'<blockquote><p><strong>Détecter :</strong> {e(v["detection"])}</p>'
                     f'<p><strong>Corriger :</strong> {e(v["remediation"])}</p></blockquote>')
        elif v.get("resume"):
            o.append(f'<p>{e(v["resume"])}</p>')
        o.append(f'<p><small><strong>Produit :</strong> {e(v["produit"])}<br><strong>Correctif :</strong> {e(v["correctif"])}'
                 f'{"<br><strong>Contournement :</strong> " + e(v["contournement"]) if v.get("contournement") else ""}'
                 f'{"<br>Sources : " + src_html(v["sources"]) if v.get("sources") else ""}</small></p>')

    if d.get("suivi") or d.get("echeances"):
        o.append("<hr><h2>Suivi</h2>")
        if d.get("suivi"):
            o.append("<ul>" + "".join(f'<li><strong>{e(x["sujet"])}</strong> — {e(x["nouveau"])}'
                                      f'{" · " + src_html([x["source"]]) if x.get("source") else ""}</li>' for x in d["suivi"]) + "</ul>")
        if d.get("echeances"):
            o.append("<p><strong>Échéances KEV des 7 prochains jours :</strong></p><ul>" +
                     "".join(f'<li>{e(x["echeance"])} — <a href="https://nvd.nist.gov/vuln/detail/{e(x["cve"])}">{e(x["cve"])}</a> {e(x["produit"])}</li>'
                             for x in d["echeances"]) + "</ul>")

    if d["menaces"]:
        o.append("<hr><h2>Menaces &amp; campagnes</h2>")
    for m in d["menaces"]:
        o.append(f'<h3>{e(m["titre"])}</h3>')
        if m.get("comment") or m.get("pourquoi"):
            o.append(f'<p><strong>Quoi.</strong> {e(m["quoi"])}</p>')
            o.append(f'<p><strong>Comment.</strong> {e(m.get("comment", "N/A"))}</p>')
            o.append(f'<p><strong>Pourquoi c\'est important.</strong> {e(m.get("pourquoi", "N/A"))}</p>')
        else:
            o.append(f'<p>{e(m["quoi"])}</p>')
        extra = []
        if m.get("acteur") and m["acteur"] != "N/A":
            extra.append(f'<strong>Attribution :</strong> {e(m["acteur"])} (confiance {CONF.get(m.get("confiance", 0))})')
        if m.get("ttps"):
            extra.append("<strong>TTPs :</strong> " + ", ".join(f'<a href="{ttp_url(t[0])}">{e(t[0])}</a> {e(t[1])}' for t in m["ttps"]))
        if m.get("sources"):
            extra.append("Sources : " + src_html(m["sources"]))
        if extra:
            o.append("<p><small>" + "<br>".join(extra) + "</small></p>")

    rw = d["ransomware"]
    o.append("<hr><h2>Ransomware — France</h2>")
    if rw.get("victimes"):
        o.append("<ul>" + "".join(f'<li><strong>{e(r["victime"])}</strong> — {e(r["groupe"])}, {e(r["secteur"])}, {e(r["date"])}. '
                                   f'<em>{e(r["statut"])}</em>{". " + e(r["note"]) if r.get("note") else ""}</li>'
                                   for r in rw["victimes"]) + "</ul>")
    else:
        o.append("<p>Aucune revendication visant la France.</p>")
    if rw.get("tendance"):
        g = ", ".join(f"{x[0]} ({x[1]})" for x in rw.get("groupes", []))
        o.append(f'<p><small>{e(rw["tendance"])}{(" Plus actifs : " + e(g) + ".") if g else ""}</small></p>')

    if d["fuites"]:
        o.append("<hr><h2>Fuites de données</h2><ul>")
        o += [f'<li><strong>{e(f["victime"])}</strong> ({e(f["pays"])}) — {e(f["volume"])}. {e(f["donnees"])}. '
              f'<em>{e(f["statut"])}</em>{" · " + src_html([f["source"]]) if f.get("source") else ""}</li>' for f in d["fuites"]]
        o.append("</ul>")
    if d.get("en_bref"):
        o.append("<hr><h2>En bref</h2><ul>" + "".join(f'<li>{e(x["texte"])}{" · " + src_html([x["source"]]) if x.get("source") else ""}</li>'
                                                     for x in d["en_bref"]) + "</ul>")
    if d.get("iocs"):
        o.append("<hr><h2>IOC</h2><ul>")
        o += [f'<li><code>{e(i["valeur"])}</code> — {e(i["type"])}, {e(i["contexte"])}</li>' for i in d["iocs"]]
        o.append("</ul>")
    if d.get("regl"):
        o.append("<hr><h2>Réglementaire</h2><ul>" + "".join(f"<li>{e(r)}</li>" for r in d["regl"]) + "</ul>")
    if concepts_of(d):
        o.append("<hr><h2>Concepts à approfondir</h2>")
        for c in concepts_of(d):
            o.append(f'<h3>{e(c["terme"])}</h3><p><strong>C\'est quoi ?</strong> {e(c["definition"])}</p>')
            if c.get("fonctionnement"):
                o.append(f'<p><strong>Comment ça marche ?</strong> {e(c["fonctionnement"])}</p>')
            if c.get("dans_actu"):
                o.append(f'<p><small>Dans l\'actu du jour : {e(c["dans_actu"])}</small></p>')
    o.append(f'<hr><p><small>Bulletin généré automatiquement à partir de sources publiques ; les revendications non confirmées sont signalées « Non vérifiée ».<br>Sources consultées : {e(d.get("consultees", ""))}.<br>Indisponibles : {e(d.get("indispo", "aucune"))}.</small></p>')
    return "\n".join(o)


# ---------- note Markdown pour Obsidian ----------
MD_FIX = [("`", "'"), ("[[", "[ ["), ("]]", "] ]"), ("{{", "{ {"), ("<", "&lt;"), (">", "&gt;"), ("%%", "% %"),
          ("$$", "$ $"), ("obsidian://", "obsidian[:]//"), ("\r", " "), ("\n", " ")]


def md_safe(x, key=""):
    """Copie du bulletin où chaque texte est rendu inerte pour Obsidian (pas de code, d'inclusion, de HTML, d'URI obsidian)."""
    if isinstance(x, dict):
        return {k: (v if k in ("u", "calc", "niveau", "p", "prio", "confiance", "verif", "kev") else md_safe(v, k)) for k, v in x.items()}
    if isinstance(x, list):
        return [md_safe(v, key) for v in x]
    if isinstance(x, str):
        for a, b in MD_FIX:
            x = x.replace(a, b)
        return x
    return x


def markdown(d, day):
    d = md_safe(d)
    cves = sorted({c for v in d["vulns"] for c in v["cves"]})
    q = lambda s: str(s).replace('"', "'")
    o = ["---", f"date: {day[:10]}", f'titre: "Bulletin CTI — {q(d["date"])}"', f"niveau: {NIV[d['niveau']]}",
         "tlp: CLEAR", f"lecture_min: {d.get('calc', {}).get('lecture', '')}", "tags: [veille-cti, bulletin]", "cves: [" + ", ".join(cves) + "]",
         f"lien: {BASE}bulletins/{day}.html", "---", "",
         f"# Bulletin CTI — {d['date']}", "",
         f"> [!abstract] Niveau de menace : **{NIV[d['niveau']]}**", f"> {d['justification']}", f"> Période : {d['periode']}",
         f"> *{d.get('calc', {}).get('regle', '')}* · lecture ~{d.get('calc', {}).get('lecture', '?')} min", "",
         "## L'essentiel (BLUF)"]
    o += [f"- {PRIO.get(b['p'], '')} **{b['sujet']} :** {b['texte']}" for b in d["bluf"]]
    if d.get("a_venir"):
        o += ["", "## 📅 À venir"] + [f"- **{x['date']} — {x['produit']}** : {x['annonce']}{' *' + x['action'] + '*' if x.get('action') else ''}"
                                     f"{' · ' + src_md([x['source']]) if x.get('source') else ''}" for x in d["a_venir"]]
    if d.get("corrections"):
        o += ["", "## ✏️ Corrections"] + [f"- **{x['sujet']}** — {x['correction']}{' · ' + src_md([x['source']]) if x.get('source') else ''}"
                                         for x in d["corrections"]]
    if d.get("semaine"):
        st = d.get("calc", {}).get("semaine", {})
        o += ["", "## La semaine écoulée"] + [f"- {x}" for x in d["semaine"].get("points", [])]
        if d["semaine"].get("tendance"):
            o += ["", f"*{d['semaine']['tendance']}*"]
        if st:
            o += ["", f"Niveaux : {' '.join(LVL_EMO[j['niveau']] for j in st.get('jours', []))} · {st.get('p1', 0)} P1 · "
                      f"{st.get('kev', 0)} CVE au KEV · {st.get('victimes_fr', 0)} victimes ransomware FR"]
    if d.get("environnement"):
        o += ["", "## Postes de travail"] + [f"- **{x['systeme']}** — {x['titre']}. {x.get('action', '')}"
                                             f"{' · ' + src_md([x['source']]) if x.get('source') else ''}" for x in d["environnement"]]
    o += ["", "## Vulnérabilités"]
    if d.get("alertes"):
        o += ["", f"*{d['alertes']}*"]
    for v in d["vulns"]:
        kind = {1: "danger", 2: "warning", 3: "note"}.get(v["prio"], "note")
        o += ["", f"> [!{kind}] {PRIO.get(v['prio'], '')} · {v['titre']}",
              f"> `{', '.join(v['cves'])}` · CVSS **{v['cvss']}** ({v['cvssv']}) · EPSS {v['epss']}"
              f"{' (p' + v['pct'] + ')' if v.get('pct') else ''} · KEV {'**oui**' if v.get('kev') else 'non'} · "
              f"Exploitation : {STATUTS.get(v.get('statut')) or v['exploit']}{' (' + v['statut_source'] + ')' if v.get('statut_source') else ''} · PoC : {v['poc']}",
              f"> **Produit :** {v['produit']}", f"> **Type :** {v['type']}", f"> **Correctif :** {v['correctif']}"]
        if v.get("contournement"):
            o += [f"> **Contournement :** {v['contournement']}"]
        if v.get("quoi"):
            for lab, k in [("Quoi ?", "quoi"), ("Comment ?", "comment"), ("Pourquoi c'est important ?", "pourquoi"),
                           ("Détection", "detection"), ("Remédiation", "remediation")]:
                o += [">", f"> **{lab}** {v.get(k, 'N/A')}"]
        elif v.get("resume"):
            o += [">", f"> {v['resume']}"]
        if v.get("sources"):
            o += [">", f"> Sources : {src_md(v['sources'])}"]
    if d.get("suivi") or d.get("echeances"):
        o += ["", "## Suivi"] + [f"- **{x['sujet']}** — {x['nouveau']}{' · ' + src_md([x['source']]) if x.get('source') else ''}" for x in d.get("suivi", [])]
        if d.get("echeances"):
            o += ["", "**Échéances KEV des 7 prochains jours**"] + [f"- {x['echeance']} — {x['cve']} {x['produit']}" for x in d["echeances"]]
    o += ["", "## Menaces & campagnes"]
    for m in d["menaces"]:
        o += ["", f"### {m['titre']}"]
        if m.get("comment") or m.get("pourquoi"):
            o += [f"- **Quoi ?** {m.get('quoi', 'N/A')}", f"- **Comment ?** {m.get('comment', 'N/A')}",
                  f"- **Pourquoi c'est important ?** {m.get('pourquoi', 'N/A')}"]
        else:
            o.append(m["quoi"])
        if m.get("acteur") and m["acteur"] != "N/A":
            o.append(f"- **Attribution :** {m['acteur']} · confiance {CONF.get(m.get('confiance', 0))}")
        if m.get("ttps"):
            o.append("- **TTPs :** " + ", ".join(f"[{t[0]} {t[1]}]({ttp_url(t[0])})" for t in m["ttps"]))
        o.append(f"- Sources : {src_md(m.get('sources'))}")
    rw = d["ransomware"]
    o += ["", "## Ransomware — France", "", "| Victime | Groupe | Secteur | Date | Statut |", "|---|---|---|---|---|"]
    o += [f"| {r['victime']} | {r['groupe']} | {r['secteur']} | {r['date']} | {r['statut']} |" for r in rw.get("victimes", [])]
    if rw.get("tendance"):
        g = ", ".join(f"{x[0]} ({x[1]})" for x in rw.get("groupes", []))
        o += ["", rw["tendance"] + (f" Groupes les plus actifs : {g}." if g else "")]
    o += ["", "## Fuites de données", "", "| Victime | Pays | Volume | Données | Statut | Source |", "|---|---|---|---|---|---|"]
    o += [f"| {f['victime']} | {f['pays']} | {f['volume']} | {f['donnees']} | {f['statut']} | {src_md([f['source']]) if f.get('source') else ''} |" for f in d["fuites"]]
    if d.get("en_bref"):
        o += ["", "## En bref"] + [f"- {x['texte']}{' · ' + src_md([x['source']]) if x.get('source') else ''}" for x in d["en_bref"]]
    if d.get("iocs"):
        o += ["", "## IOC notables", "", "| Type | Valeur | Contexte | Source |", "|---|---|---|---|"]
        o += [f"| {i['type']} | `{i['valeur']}` | {i['contexte']} | {i['source']} |" for i in d["iocs"]]
    if d.get("regl"):
        o += ["", "## Réglementaire & institutionnel"] + [f"- {r}" for r in d["regl"]]
    if concepts_of(d):
        o += ["", "## Concepts à approfondir"]
        for c in concepts_of(d):
            o += ["", f"> [!info] {c['terme']}", f"> **C'est quoi ?** {c['definition']}"]
            if c.get("fonctionnement"):
                o += [">", f"> **Comment ça marche ?** {c['fonctionnement']}"]
            if c.get("dans_actu"):
                o += [">", f"> *Dans l'actu du jour : {c['dans_actu']}*"]
    o += ["", "---", f"*Sources consultées : {d.get('consultees', '')}. Indisponibles : {d.get('indispo', 'aucune')}.*", ""]
    return "\n".join(o)


def load_critique_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("critique", ROOT / "scripts" / "critique.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod



def bust(html_text):
    """Ajoute ?v=<empreinte> aux scripts et feuilles de style du site : une page et son script restent
    toujours de la même version, même si le navigateur a gardé l'une des deux en cache."""
    for rel in ("assets/bulletin.js", "assets/app.js", "assets/fonts.css"):
        f = ROOT / rel
        if f.exists():
            h = hashlib.sha256(f.read_bytes()).hexdigest()[:10]
            html_text = html_text.replace(f'/veille-cti/{rel}"', f'/veille-cti/{rel}?v={h}"')
    return html_text

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--donnees", default=str(ROOT), help="dossier de la branche donnees")
    ap.add_argument("--sortie", default=str(ROOT / "_site"), help="dossier du site généré")
    ap.add_argument("--notes", default=None, help="dossier des notes Obsidian générées")
    ap.add_argument("--verifier", nargs="*", help="contrôler ces fichiers de données sans rien générer")
    a = ap.parse_args()
    D = pathlib.Path(a.donnees)

    if a.verifier is not None:
        ok = True
        for f in a.verifier:
            p = D / f if not pathlib.Path(f).is_absolute() else pathlib.Path(f)
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}(-\d{4})?", p.stem) or p.parent.name != "data":
                print(f"{f} : nom ou emplacement refusé (attendu data/AAAA-MM-JJ[-HHMM].json)"); ok = False; continue
            try:
                validate(json.loads(p.read_text(encoding="utf-8")), p.stem)
                print(f"{f} : valide")
            except (SystemExit, ValueError) as ex:
                print(f"{f} : {ex}"); ok = False
        sys.exit(0 if ok else 1)

    OUT = pathlib.Path(a.sortie)
    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "bulletins").mkdir(parents=True)
    NOTES = pathlib.Path(a.notes) if a.notes else None
    if NOTES:
        if NOTES.exists():
            shutil.rmtree(NOTES)
        NOTES.mkdir(parents=True)
    tpl = bust((ROOT / "template.html").read_text(encoding="utf-8"))

    items, refus = [], []
    for f in sorted((D / "data").glob("????-??-??*.json")):
        day = f.stem
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}(-\d{4})?", day):
            refus.append(f"{f.name} : nom refusé"); continue
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            validate(d, day)
        except (SystemExit, ValueError) as ex:
            refus.append(f"{f.name} : {str(ex)[:300]}"); continue  # un fichier invalide est écarté, le reste est publié
        d["niveau"], regle = compute_level(d)
        d["calc"] = {"regle": regle}
        items.append((day, d))
    for day, d in items:
        if d.get("semaine"):
            d["calc"]["semaine"] = week_stats(day, items)
        d["calc"]["lecture"] = reading_minutes(d)
        (OUT / "bulletins" / f"{day}.html").write_text(page(d, tpl), encoding="utf-8")
        note = markdown(d, day)
        (OUT / "bulletins" / f"{day}.md").write_text(note, encoding="utf-8")
        if NOTES:
            (NOTES / f"{day}.md").write_text(note, encoding="utf-8")
    items.sort(key=lambda x: x[0], reverse=True)

    now = format_datetime(datetime.datetime.now(PARIS))
    rss = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/" xmlns:atom="http://www.w3.org/2005/Atom">',
           "<channel>", "<title>Bulletin CTI quotidien</title>", f"<link>{BASE}</link>",
           f'<atom:link href="{BASE}feed.xml" rel="self" type="application/rss+xml"/>',
           "<description>Bulletin de veille cybersécurité quotidien : vulnérabilités exploitées, menaces, ransomware, fuites de données.</description>",
           "<language>fr-fr</language>", f"<lastBuildDate>{now}</lastBuildDate>"]
    for day, d in items[:30]:
        y, m, j = map(int, day[:10].split("-"))
        hm = day[11:15] if len(day) >= 15 else "0635"
        pub = format_datetime(datetime.datetime(y, m, j, int(hm[:2]), int(hm[2:]), tzinfo=PARIS))
        url = f"{BASE}#{day}"
        desc = f'Niveau {NIV[d["niveau"]]} — {d["justification"]}'
        rss += ["<item>", f"<title>{e(short_title(day, d))}</title>",
                f"<link>{url}</link>", f'<guid isPermaLink="true">{url}</guid>', f"<pubDate>{pub}</pubDate>",
                f"<description>{e(desc)}</description>",
                "<content:encoded><![CDATA[" + fragment(d, day).replace("]]>", "]]&gt;") + "]]></content:encoded>", "</item>"]
    rss += ["</channel>", "</rss>", ""]
    (OUT / "feed.xml").write_text("\n".join(rss), encoding="utf-8")

    if items:
        (OUT / "latest.html").write_text(page(items[0][1], tpl), encoding="utf-8")
    idx = []
    for day, d in items:
        hm = day[11:15]
        texts = [d["date"], d.get("justification", "")] + [b["sujet"] + " " + b["texte"] for b in d["bluf"]]
        texts += [v["titre"] + " " + v.get("produit", "") + " " + " ".join(v["cves"]) for v in d["vulns"]]
        texts += [m["titre"] + " " + m.get("acteur", "") for m in d["menaces"]]
        texts += [r["victime"] + " " + r["groupe"] for r in d["ransomware"].get("victimes", [])]
        texts += [f["victime"] for f in d["fuites"]]
        idx.append({"id": day, "date": d["date"], "niveau": d["niveau"],
                    "edition": f"Édition de {hm[:2]}h{hm[2:]}" if hm else "Édition du matin",
                    "p1": sum(1 for v in d["vulns"] if v["prio"] == 1),
                    "lecture": d.get("calc", {}).get("lecture"),
                    "resume": " · ".join(b["sujet"] for b in d["bluf"][:3]),
                    "cves": sorted({c for v in d["vulns"] for c in v["cves"]}),
                    "search": " ".join(texts).lower()})
    shell = bust((ROOT / "scripts" / "index_template.html").read_text(encoding="utf-8"))
    (OUT / "index.html").write_text(shell.replace("__DATA__", json.dumps(idx, ensure_ascii=False).replace("</", "<\\/")), encoding="utf-8")

    # Alertes CVE critiques : régénérées / assainies, puis flux RSS
    crit = load_critique_module()
    (OUT / "critique" / "archive").mkdir(parents=True)
    alerts = [clean_alert(x, crit) for x in json.loads((D / "critique" / "items.json").read_text(encoding="utf-8"))] \
        if (D / "critique" / "items.json").exists() else []
    (OUT / "critique" / "items.json").write_text(json.dumps(alerts, ensure_ascii=False), encoding="utf-8")
    months = []
    for f in sorted((D / "critique" / "archive").glob("????-??.json"), reverse=True):
        if re.fullmatch(r"\d{4}-\d{2}", f.stem):
            arch = [clean_alert(x, crit) for x in json.loads(f.read_text(encoding="utf-8"))]
            (OUT / "critique" / "archive" / f.name).write_text(json.dumps(arch, ensure_ascii=False), encoding="utf-8")
            months.append(f.stem)
    (OUT / "critique" / "archive" / "index.json").write_text(json.dumps(months), encoding="utf-8")
    crit.write_feed(alerts, OUT / "critique.xml")

    # Fichiers statiques (code de main uniquement)
    for name in ("assets", "icons"):
        shutil.copytree(ROOT / name, OUT / name)
    shutil.copy(ROOT / "manifest.webmanifest", OUT / "manifest.webmanifest")
    (OUT / ".nojekyll").write_text("", encoding="utf-8")
    print(f"{len(items)} bulletin(s), {len(alerts)} alerte(s), {len(months)} mois d'archive publiés dans {OUT}")
    for r in refus:
        print("ÉCARTÉ :", r)


if __name__ == "__main__":
    main()

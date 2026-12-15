#!/usr/bin/env python3
"""Flux « CVE critiques » (GitHub Actions : passages planifiés + un passage à chaque bulletin du matin).

Déclencheurs (une alerte par produit, par type et par jour ; CVE regroupées) :
  🔴 KEV     : ajout au catalogue CISA KEV (exploitation confirmée) ;
  🔴 CERT-FR : nouvelle alerte CERTFR-AAAA-ALE-NNN ;
  🔴 PRESSE  : CVE décrite comme exploitée / zero-day par au moins 2 sources, ou par un avis éditeur, avant le KEV ;
  🟠/🔴 EDITEUR : avis critique (Cisco, Fortinet) ; rouge s'il signale une exploitation ;
  🟠 NVD     : CVE publiée depuis moins de 14 jours, CVSS ≥ 9, réseau sans authentification, produit surveillé ;
  🟠 EPSS    : CVE déjà suivie dont l'EPSS dépasse 0,5 après une hausse d'au moins 0,3 en 7 jours.
Les alertes des 7 derniers jours sont mises à jour (CVSS, EPSS, PoC, entrée au KEV).
Au-delà de 60 alertes, les plus anciennes sont archivées dans critique/archive/AAAA-MM.json.
Bibliothèque standard uniquement.
"""
import datetime as dt
import os
import html
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from email.utils import format_datetime, parsedate_to_datetime

ROOT = pathlib.Path(__file__).resolve().parent.parent          # code de confiance (branche main)
DATA = pathlib.Path(os.environ.get("DONNEES", ROOT))           # données non fiables (branche donnees)
DIR = DATA / "critique"
ARCH = DIR / "archive"
MAX_BYTES = 12_000_000  # au-delà, la réponse est refusée (protection contre les réponses géantes)
STATE, ITEMS = DIR / "state.json", DIR / "items.json"
BASE = "https://theophanelg.github.io/veille-cti/"
KEV_URLS = ["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"]
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
CVELIST = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{b}xxx/{cid}.json"
POC_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{y}/{cid}.json"
CERT_URL = "https://cert.cyber.gouv.fr/alerte/"
NEWS = {"BleepingComputer": "https://www.bleepingcomputer.com/feed/",
        "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
        "SecurityWeek": "https://www.securityweek.com/feed/",
        "The Record": "https://therecord.media/feed/",
        "SANS ISC": "https://isc.sans.edu/rssfeed_full.xml"}
PSIRT = {"Cisco": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
         "Fortinet": "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
         "Microsoft": "https://api.msrc.microsoft.com/update-guide/rss"}
UA = {"User-Agent": "Mozilla/5.0 (veille-cti; +https://github.com/Theophanelg/veille-cti)"}
e = lambda s: html.escape(str(s if s is not None else ""), quote=True)
NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
LOG = []
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
EXPLOIT_RE = re.compile(r"\b(actively exploited|exploited|exploitation (detected|attempts|activity|in the wild)|under (active )?attack|"
                        r"zero[- ]day|0-day|in[- ]the[- ]wild|hackers? (target|exploit|abuse|hijack)|attackers? (target|exploit|abuse)|"
                        r"exploitée?s?|activement exploitée)\b", re.I)
# Formulations hypothétiques ou négatives : ne prouvent aucune exploitation
HYPO_RE = re.compile(r"\b(could|can|may|might|would|if|once|when|successfully|be)\s+(be\s+)?(actively\s+)?exploit(ed|able)\b|\bexploitable\b|"
                     r"\bexploitation (is )?(less|more) likely\b|\bexploitation unlikely\b", re.I)
NEG_RE = re.compile(r"\b(not|no sign|no evidence|no indication|no reports?|aren't|isn't|wasn't|weren't|non|pas)\b[^.\n]{0,40}\bexploit|"
                    r"\bexploited\s*[:=|]\s*no\b|\bexploited\W+no\b", re.I)


def _exploit_hit(seg):
    return bool(EXPLOIT_RE.search(HYPO_RE.sub(" ", seg))) and not NEG_RE.search(seg)


def exploited_cves(title, body):
    """CVE dont l'exploitation est affirmée DANS LA MÊME phrase ou ligne de tableau (et non ailleurs dans l'article).
    Exception : article mono-sujet (≤ 2 CVE) dont le titre affirme l'exploitation. Renvoie (cves exploitées, toutes les cves, article « exploitation »)."""
    segs = [x for x in re.split(r"(?<=[.!?])\s+|\n", body[:12000]) if x.strip()]
    found, any_hit = set(), _exploit_hit(title)
    for seg in segs:
        if _exploit_hit(seg):
            any_hit = True
            found.update(CVE_RE.findall(seg))
    every = set(CVE_RE.findall(title + " " + body))
    if _exploit_hit(title) and len(every) <= 2:
        found |= every
    return found, every, any_hit


SCAN_RE = re.compile(r"\b(probing|probes?|scann(ing|ed)|scans?\s+(for|targeting)|reconnaissance|honeypots?|mass[- ]scan|recherche de cibles|sondages?)\b", re.I)


def scanned_cves(body):
    """CVE citées dans la même phrase qu'une activité de scan / sondage observée (sans exploitation affirmée)."""
    out = set()
    for seg in re.split(r"(?<=[.!?])\s+|\n", body[:12000]):
        if SCAN_RE.search(seg) and not NEG_RE.search(seg):
            out.update(CVE_RE.findall(seg))
    return out


def ssvc_of(cid):
    """Évaluation CISA (enrichissement « Vulnrichment » du dépôt CVE) : exploitation none / poc / active."""
    for adp in (cvelist(cid) or {}).get("containers", {}).get("adp", []) or []:
        for m in adp.get("metrics", []) or []:
            other = m.get("other") or {}
            if other.get("type") == "ssvc":
                for opt in (other.get("content") or {}).get("options", []) or []:
                    if "Exploitation" in opt:
                        return str(opt["Exploitation"]).lower()
    return None


STATUTS = {"confirmee": "Confirmée", "signalee": "Signalée, non confirmée", "scans": "Scans observés",
           "poc": "PoC public", "aucune": "Aucune connue"}


def statut_of(it):
    """Statut d'exploitation gradué [code, libellé, source], du plus fort au plus faible, toutes CVE de l'alerte confondues."""
    sf = it.get("statut_force")
    if isinstance(sf, list) and len(sf) == 3 and sf[0] in STATUTS and all(isinstance(x, str) and len(x) < 300 for x in sf):
        return [sf[0], STATUTS[sf[0]], sf[2]]
    data = it.get("data", {})
    kind, rouge = it.get("kind"), it.get("niveau") == "rouge"
    if kind == "KEV" or any(d.get("kev") for d in data.values()):
        return ["confirmee", STATUTS["confirmee"], "catalogue CISA KEV"]
    if kind == "CERT-FR":
        return ["confirmee", STATUTS["confirmee"], "alerte CERT-FR"]
    if kind == "EDITEUR" and rouge:
        return ["confirmee", STATUTS["confirmee"], "avis de l'éditeur"]
    if any(d.get("ssvc") == "active" for d in data.values()):
        return ["confirmee", STATUTS["confirmee"], "CISA (SSVC : exploitation active)"]
    if kind == "PRESSE" and rouge:
        return ["signalee", STATUTS["signalee"], "presse et éditeurs de sécurité, pas encore au KEV ni confirmée par l'éditeur"]
    sc = next((d["scans"] for d in data.values() if d.get("scans")), None)
    if sc:
        return ["scans", STATUTS["scans"], f"{sc.get('src', 'presse')} : activité de scan, pas d'exploitation confirmée"]
    if any((d.get("poc") or 0) > 0 or d.get("ssvc") == "poc" for d in data.values()):
        return ["poc", STATUTS["poc"], "code d'exploitation public (non vérifié)"]
    if not data:
        return ["inconnu", "Non évaluée", "alerte antérieure aux données détaillées"]
    return ["aucune", STATUTS["aucune"], ""]


def correctif_of(it):
    """[état, détail] : « Disponible » si des versions corrigées sont publiées ou si l'éditeur a publié un correctif."""
    data = it.get("data", {})
    fixed = [v for d in data.values() for v in d.get("versions", []) if "corrigé en" in v]
    if fixed:
        return ["Disponible", "versions corrigées listées ci-dessous"]
    ref = next((d["patch_ref"] for d in data.values() if d.get("patch_ref")), None)
    if ref:
        return ["Avis éditeur publié", ref]
    if it.get("kind") == "CERT-FR":
        return ["Voir l'alerte CERT-FR", "solutions et contournements détaillés par le CERT-FR"]
    if any(d.get("kev_action") for d in data.values()):
        return ["Voir l'action requise", "consigne CISA ci-dessous"]
    return ["Non indiqué", "vérifier l'avis de l'éditeur"]


def tidy_name(name):
    """« Microsoft Microsoft Teams » → « Microsoft Teams »."""
    return re.sub(r"^(\S+)\s+\1\b", r"\1", (name or "").strip(), flags=re.I)


def tidy_version(v):
    """« Win 11 24H2 10.0.26100.0 → < 10.0.26100.10248 (corrigé en 10.0.26100.10248) » → « Win 11 24H2 : corrigé en 10.0.26100.10248 »."""
    v = tidy_name(v)
    return re.sub(r"\s+(?:\S+\s+→\s+)?<\s+(\S+)\s+\(corrigé en \1\)$", r" : corrigé en \1", v)


GENERIC = {"windows", "linux", "server", "software", "cms", "plugin", "firmware", "web", "app", "application", "client", "core", "n/a"}
URL_OK = re.compile(r"^https?://[^\s\"'<>`]+$")
NOISE = re.compile(r"(plugin|theme|add-on|extension) for (wordpress|joomla|drupal)|wordpress (plugin|theme)|joomla (component|extension)|drupal module", re.I)
ENV = [("Windows", r"\bwindows\b|\bmicrosoft (office|exchange|sharepoint)\b|\bwin32k\b|\bntlm\b"),
       ("Linux", r"\blinux\b|\bubuntu\b|\bdebian\b|\bred hat\b|\bfedora\b|\bsuse\b|\barch linux\b|\bglibc\b|\bopenssh\b|\bsudo\b|\bsystemd\b|\bopenssl\b"),
       ("Navigateur", r"\bchrome\b|\bchromium\b|\bfirefox\b|\bsafari\b|\bwebkit\b|\bmicrosoft edge\b")]
KIND_TAG = {"KEV": "KEV", "CERT-FR": "CERT-FR", "PRESSE": "signalée par la presse", "EDITEUR": "avis éditeur",
            "EPSS": "EPSS en hausse", "NVD": "nouvelle CVE"}


def safe_url(u):
    u = str(u or "").strip()
    return u if URL_OK.match(u) else ""


def get(url, as_json=True, tries=3, quiet404=False):
    err = None
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=40) as r:
                body = r.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    raise ValueError("réponse trop volumineuse")
                raw = body.decode("utf-8", "replace")
                return json.loads(raw) if as_json else raw
        except urllib.error.HTTPError as ex:
            if ex.code == 404 and quiet404:
                return None
            err = ex
        except Exception as ex:  # noqa: BLE001
            err = ex
        if i < tries - 1:
            time.sleep(5 * (i + 1))
    LOG.append(f"échec {url.split('?')[0]} : {err}")
    return None


def load(p, default):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return default


def fr_num(x, nd=1):
    return f"{x:.{nd}f}".replace(".", ",")


def parse_date(s):
    if not s:
        return None
    s = s.strip()
    try:
        d = parsedate_to_datetime(s)
    except Exception:  # noqa: BLE001
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except Exception:  # noqa: BLE001
            return None
    return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).astimezone(dt.timezone.utc)


def watchlist():
    return [l.strip().lower() for l in (ROOT / "critique" / "watchlist.txt").read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.strip().startswith("#")]


def match_watch(text, words):
    t = text.lower()
    return next((w for w in words if re.search(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", t)), None)


def env_tags(text):
    t = text.lower()
    return [name for name, rx in ENV if re.search(rx, t)]


def short_product(name):
    return (re.split(r"\s(?:v?\d|<|≤|before|through|prior)", name)[0].strip(" ,;:(") or name)[:60]


# ---------- informations par CVE : CVE List (éditeur), NVD, EPSS, PoC, KEV ----------
CACHE = {}


def cvelist(cid):
    if cid not in CACHE:
        y, n = cid.split("-")[1], int(cid.split("-")[2])
        CACHE[cid] = get(CVELIST.format(y=y, b=n // 1000, cid=cid), tries=2, quiet404=True)
    return CACHE[cid]


def poc_count(cid):
    """Dépôts de PoC référencés par l'index public nomi-sec/PoC-in-GitHub : nombre, 0 si aucun, None si inconnu."""
    try:
        with urllib.request.urlopen(urllib.request.Request(POC_URL.format(y=cid.split("-")[1], cid=cid), headers=UA), timeout=20) as r:
            return len(json.loads(r.read(MAX_BYTES).decode("utf-8", "replace")))
    except urllib.error.HTTPError as ex:
        return 0 if ex.code == 404 else None
    except Exception:  # noqa: BLE001
        return None


def metrics_from(container):
    best = None
    for m in (container or {}).get("metrics", []) or []:
        for k, v in m.items():
            if k.startswith("cvssV") and isinstance(v, dict) and v.get("baseScore") is not None:
                if best is None or float(v["baseScore"]) > best["score"]:
                    best = {"score": float(v["baseScore"]), "version": k.replace("cvssV", "").replace("_", "."), "vector": v.get("vectorString", "")}
    return best


def nvd_metrics(cve):
    best = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in (cve or {}).get("metrics", {}).get(key, []):
            d = m.get("cvssData", {})
            if d.get("baseScore") is not None and (best is None or float(d["baseScore"]) > best["score"]):
                best = {"score": float(d["baseScore"]), "version": d.get("version", ""), "vector": d.get("vectorString", ""), "source": "NVD"}
    return best


def best_metrics(cid, nvd_rec=None):
    met = nvd_metrics(nvd_rec)
    if met:
        return met
    rec = cvelist(cid) or {}
    m = metrics_from(rec.get("containers", {}).get("cna"))
    if m:
        m["source"] = "éditeur (CNA)"
        return m
    for adp in rec.get("containers", {}).get("adp", []) or []:
        m = metrics_from(adp)
        if m:
            m["source"] = adp.get("providerMetadata", {}).get("shortName", "ADP")
            return m
    return None


def versions_of(cid, nvd_rec=None):
    out = []
    for conf in (nvd_rec or {}).get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                p = m.get("criteria", "").split(":")
                if not m.get("vulnerable") or len(p) < 6:
                    continue
                name = f"{p[3]} {p[4]}".replace("_", " ")
                if m.get("versionEndExcluding"):
                    out.append(f"{name} < {m['versionEndExcluding']} (corrigé en {m['versionEndExcluding']})")
                elif m.get("versionEndIncluding"):
                    out.append(f"{name} ≤ {m['versionEndIncluding']}")
                elif p[5] not in ("*", "-"):
                    out.append(f"{name} {p[5]}")
    if out:
        return list(dict.fromkeys(out))[:6]
    singles = {}
    for a in (cvelist(cid) or {}).get("containers", {}).get("cna", {}).get("affected", []) or []:
        name = " ".join(x for x in (a.get("vendor"), a.get("product")) if x and x.lower() not in ("n/a", "unknown"))
        for v in a.get("versions", []) or []:
            if v.get("status") != "affected":
                continue
            start = f"{v['version']} → " if v.get("version") not in (None, "0", "*", "") else ""
            if v.get("lessThan"):
                out.append(f"{name} {start}< {v['lessThan']} (corrigé en {v['lessThan']})")
            elif v.get("lessThanOrEqual"):
                out.append(f"{name} {start}≤ {v['lessThanOrEqual']}")
            elif v.get("version") not in (None, "*", "0", ""):
                singles.setdefault(name, []).append(v["version"])
    for name, vs in singles.items():  # versions listées une à une : résumées en une ligne
        out.append(f"{name} {vs[0]}" if len(vs) == 1 else f"{name} {vs[0]} … {vs[-1]} ({len(vs)} versions listées)")
    return list(dict.fromkeys(out))[:6]


def products(cid, nvd_rec=None, kev=None):
    """Produits réellement touchés : KEV > CVE List (éditeur) > CPE NVD. Jamais la description entière."""
    if kev:
        return [tidy_name(f'{kev["vendorProject"]} {kev["product"]}')]
    names = []
    for a in (cvelist(cid) or {}).get("containers", {}).get("cna", {}).get("affected", []) or []:
        n = " ".join(x for x in (a.get("vendor"), a.get("product")) if x and x.lower() not in ("n/a", "unknown"))
        if n:
            names.append(n)
    for conf in (nvd_rec or {}).get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                p = m.get("criteria", "").split(":")
                if len(p) > 5 and m.get("vulnerable"):
                    names.append(f"{p[3]} {p[4]}".replace("_", " ").title())
    return list(dict.fromkeys(tidy_name(n) for n in names))


def product_keys(cid):
    """Noms de produit (sans éditeur) servant à rattacher un article sans numéro de CVE à cette CVE."""
    keys = set()
    for a in (cvelist(cid) or {}).get("containers", {}).get("cna", {}).get("affected", []) or []:
        p = (a.get("product") or "").lower().strip()
        for k in (p, re.sub(r"\b(cms|server|software|plugin|for wordpress|firmware)\b", "", p).strip()):
            if len(k) >= 4 and k not in GENERIC:
                keys.add(k)
    return keys


def cve_info(cid, nvd_rec=None, kev=None, ep=None):
    rec = cvelist(cid) or {}
    cna = rec.get("containers", {}).get("cna", {})
    met = best_metrics(cid, nvd_rec)
    desc = next((d["value"] for d in (nvd_rec or {}).get("descriptions", []) if d.get("lang") == "en"), "") or \
        next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    raw_refs = (nvd_rec or {}).get("references") or cna.get("references") or []
    refs = [safe_url(r.get("url")) for r in raw_refs]
    patch_ref = next((safe_url(r.get("url")) for r in raw_refs
                      if {"patch", "vendor-advisory", "Patch", "Vendor Advisory"} & set(r.get("tags") or []) and safe_url(r.get("url"))), None)
    info = {"cvss": met["score"] if met else None, "cvss_v": met["version"] if met else None,
            "cvss_src": met.get("source") if met else None, "vector": met["vector"] if met else "",
            "epss": ep[0] if ep else None, "pct": ep[1] if ep else None, "poc": poc_count(cid),
            "versions": versions_of(cid, nvd_rec), "desc": desc[:900], "refs": [r for r in refs if r][:5],
            "publiee": (nvd_rec or {}).get("published") or rec.get("cveMetadata", {}).get("datePublished"),
            "ssvc": ssvc_of(cid), "patch_ref": patch_ref, "scans": SCANS.get(cid)}
    if kev:
        info.update({"kev": kev.get("dateAdded"), "kev_name": kev.get("vulnerabilityName"), "kev_action": kev.get("requiredAction"),
                     "kev_due": kev.get("dueDate"), "kev_ransom": kev.get("knownRansomwareCampaignUse")})
    return info


def epss(cves, series=False):
    res = {}
    cves = list(dict.fromkeys(cves))
    for i in range(0, len(cves), 80):
        q = f"{EPSS_URL}?cve={','.join(cves[i:i + 80])}" + ("&scope=time-series" if series else "")
        for r in (get(q) or {}).get("data", []):
            res[r["cve"]] = r if series else (float(r["epss"]), float(r["percentile"]))
    return res


# ---------- sources ----------
def load_kev():
    merged = {}
    for url in KEV_URLS:  # site de la CISA puis sa copie GitHub : la première qui contient l'entrée gagne
        for v in (get(url, tries=2) or {}).get("vulnerabilities", []):
            merged.setdefault(v["cveID"], v)
    return merged


def nvd_recent(since):
    out = {}
    start = (since - dt.timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end = NOW.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    for sev in ("cvssV3Severity", "cvssV4Severity"):
        q = urllib.parse.urlencode({"lastModStartDate": start, "lastModEndDate": end, sev: "CRITICAL", "resultsPerPage": 2000})
        for item in (get(f"{NVD_URL}?{q}") or {}).get("vulnerabilities", []):
            out[item["cve"]["id"]] = item["cve"]
        time.sleep(7)  # limite NVD sans clé : 5 requêtes / 30 s
    return out


def rss(url):
    text = get(url, as_json=False, tries=2)
    if not text or re.search(r"<!ENTITY|<!DOCTYPE[^>]*\[", text[:5000], re.I):
        return []  # flux absent ou déclarant des entités XML (bombe XML) : ignoré
    try:
        root = ET.fromstring(text.encode("utf-8"))
    except ET.ParseError:
        return []
    out = []
    for it in root.iter("item"):
        d = parse_date(it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date"))
        body = (it.findtext("description") or "") + " " + (it.findtext("{http://purl.org/rss/1.0/modules/content/}encoded") or "")
        out.append({"titre": html.unescape(re.sub(r"<[^>]+>", " ", it.findtext("title") or "")).strip(),
                    "url": (it.findtext("link") or "").strip(), "date": d, "texte": html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"(?i)<\s*/?\s*(td|th)\b[^>]*>", " | ",
                    re.sub(r"(?i)<\s*(br|/p|/tr|/li|/h\d|/div|/blockquote)\b[^>]*>", "\n", body))))})
    return out


def certfr_alerts():
    page = get(CERT_URL, as_json=False) or ""
    found, ids = [], set()
    for m in re.finditer(r'href="([^"]*?(CERTFR-\d{4}-ALE-\d{3,4})[^"]*)"', page):
        url, ref = m.group(1), m.group(2)
        if ref in ids:
            continue
        ids.add(ref)
        url = ("https://cert.cyber.gouv.fr" + url) if url.startswith("/") else url
        if url.startswith("https://cert.cyber.gouv.fr/"):
            found.append({"ref": ref, "url": url})
    return found


def certfr_title(url, ref):
    m = re.search(r"<title>(.*?)</title>", get(url, as_json=False, tries=1) or "", re.S)
    title = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip() if m else ""
    return re.sub(r"\s*[|–-]\s*CERT-FR.*$", "", title) or ref


# ---------- rendu ----------
def render(it):
    """HTML de l'alerte (flux RSS et interface), reconstruit à chaque mise à jour."""
    st, co = statut_of(it), correctif_of(it)
    rows = [f'<p><strong>Exploitation :</strong> {e(st[1])}{" — " + e(st[2]) if st[2] else ""}<br>'
            f'<strong>Correctif :</strong> {e(co[0])}' + (f' — <a href="{e(co[1])}">avis</a>' if co[1].startswith("http") else f" — {e(co[1])}")
            + (f'<br><strong>Contournement :</strong> {e(it["contournement"])}' if it.get("contournement") else "") + "</p>",
            f'<p><strong>Pourquoi cette alerte :</strong> {e(it["why"])}</p>']
    if it.get("maj"):
        rows.append(f'<p><small>Mise à jour le {e(it["maj"][:16].replace("T", " à "))} UTC : {e(it.get("maj_note", ""))}</small></p>')
    if it.get("source_url"):
        rows.append(f'<p><a href="{e(it["source_url"])}">{e(it.get("source_titre") or "Source")} →</a></p>')
    for cid in it.get("cves", []):
        d = it.get("data", {}).get(cid)
        if not d:
            continue
        if len(it["cves"]) > 1 or d.get("kev_name"):
            rows.append(f'<h3>{e(d.get("kev_name") or cid)}</h3>')
        facts = [f'<a href="https://nvd.nist.gov/vuln/detail/{e(cid)}">{e(cid)}</a>',
                 f"<strong>CVSS</strong> {fr_num(d['cvss'])} (v{e(d['cvss_v'])}, {e(d.get('cvss_src') or 'NVD')})" if d.get("cvss") is not None
                 else "<strong>CVSS</strong> pas encore noté",
                 f"<strong>EPSS</strong> {fr_num(d['epss'], 3)} · p{fr_num(d['pct'] * 100)}" if d.get("epss") is not None
                 else "<strong>EPSS</strong> pas encore calculé",
                 f"<strong>KEV</strong> {'oui, ajout le ' + e(d['kev']) if d.get('kev') else 'non'}"]
        pc = d.get("poc")
        facts.append("<strong>PoC public</strong> " + ("non référencé" if pc == 0 else "inconnu" if pc is None else
                     f'<a href="https://github.com/nomi-sec/PoC-in-GitHub/blob/master/{cid.split("-")[1]}/{cid}.json">{pc} dépôt(s) GitHub</a> (non vérifiés)'))
        rows.append("<p>" + "<br>".join(facts) + "</p>")
        if d.get("versions"):
            rows.append("<p><strong>Versions touchées :</strong><br>" + "<br>".join(e(tidy_version(v)) for v in d["versions"]) + "</p>")
        if d.get("vector"):
            rows.append(f"<p><small>Vecteur : <code>{e(d['vector'])}</code></small></p>")
        if d.get("desc"):
            rows.append(f"<blockquote><p>{e(d['desc'])}</p></blockquote>")
        if d.get("kev_action"):
            rows.append(f'<p><strong>Action requise (CISA) :</strong> {e(d["kev_action"])}'
                        f'{"<br><strong>Échéance fédérale :</strong> " + e(d["kev_due"]) if d.get("kev_due") else ""}'
                        f'{"<br><strong>Utilisée par des ransomwares :</strong> " + e(d["kev_ransom"]) if d.get("kev_ransom") else ""}</p>')
        if d.get("refs"):
            rows.append("<p><small>Références : " + " · ".join(f'<a href="{e(u)}">{e(urllib.parse.urlparse(u).netloc)}</a>' for u in d["refs"]) + "</small></p>")
    return "\n".join(rows)


def title_of(it):
    lvl = "🔴 Exploitée" if it["niveau"] == "rouge" else "🟠 Critique"
    cves = it.get("cves", [])
    ids = (cves[0] + (f" +{len(cves) - 1}" if len(cves) > 1 else "")) if cves else it.get("ref", "")
    best = max((it.get("data", {}).get(c, {}).get("cvss") or 0 for c in cves), default=0) or it.get("cvss_titre", 0)
    return f"{lvl} · {tidy_name(it['produit'])} — {ids}" + (f" · CVSS {fr_num(best)}" if best else "") + f" ({KIND_TAG[it['kind']]})"


def make_item(kind, niveau, produit, cves, why, data, extra=None):
    extra = extra or {}
    produit = tidy_name(produit)
    it = {"id": f"{kind}:{cves[0] if cves else extra.get('ref')}", "kind": kind, "niveau": niveau, "produit": produit,
          "editeur": produit.split(" ")[0], "cves": cves, "data": data, "why": why, "date": NOW.isoformat(), "maj": None,
          "link": f"https://nvd.nist.gov/vuln/detail/{cves[0]}" if cves else extra.get("source_url") or BASE}
    it.update(extra)
    it["env"] = env_tags(" ".join([produit] + [" ".join(d.get("versions", [])) for d in data.values()]))
    it["title"], it["html"] = title_of(it), render(it)
    return it


SCANS = {}


# ---------- passage ----------
def main():
    DIR.mkdir(exist_ok=True)
    state = load(STATE, {})
    SCANS.update({c: v for c, v in state.get("scans", {}).items() if v.get("date", "") >= (NOW - dt.timedelta(days=30)).isoformat()})
    items = load(ITEMS, [])
    seen = set(state.get("seen", []))
    presse = state.get("presse", {})
    bootstrap = "last" not in state
    since = dt.datetime.fromisoformat(state["last"]) if not bootstrap else NOW - dt.timedelta(days=3)
    since = max(since, NOW - dt.timedelta(days=7))
    words = watchlist()
    groups = {}  # (type, produit) -> alerte à construire
    new = []

    kev = load_kev()
    nvd = nvd_recent(since)

    # 🔴 KEV
    floor = (since - dt.timedelta(days=2)).date().isoformat()
    for cid, v in kev.items():
        if f"KEV:{cid}" in seen or v.get("dateAdded", "") < floor:
            continue
        prod = f'{v["vendorProject"]} {v["product"]}'
        groups.setdefault(("KEV", prod), {"niveau": "rouge", "cves": [],
                          "why": "ajoutée au catalogue KEV de la CISA : exploitation active confirmée."})["cves"].append(cid)
        seen.update({f"KEV:{cid}", f"PRESSE:{cid}"})

    # 🟠 NVD : CVE publiées depuis moins de 14 jours (aucune exception), produit surveillé cherché dans le produit touché
    pub_floor = (NOW - dt.timedelta(days=14)).isoformat()[:19]
    for cid, c in nvd.items():
        if f"NVD:{cid}" in seen or f"KEV:{cid}" in seen:
            continue
        pub = c.get("published") or (cvelist(cid) or {}).get("cveMetadata", {}).get("datePublished", "")
        if (pub or "")[:19] < pub_floor:
            continue  # ancienne CVE simplement modifiée par la NVD
        met = best_metrics(cid, c)
        if not met or met["score"] < 9.0 or "AV:N" not in met["vector"] or "PR:N" not in met["vector"]:
            continue
        if NOISE.search(" ".join(d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en")):
            continue
        prods = products(cid, c)
        w = match_watch(" ; ".join(prods), words) if prods else None
        if not w:
            continue
        g = groups.setdefault(("NVD", short_product(prods[0])), {"niveau": "orange", "cves": [],
                              "why": f"CVSS ≥ 9, exploitable par le réseau sans authentification, produit surveillé ({w}), publiée le {pub[:10]}."})
        g["cves"].append(cid)
        seen.add(f"NVD:{cid}")

    # 🔴 PRESSE : exploitation signalée par ≥ 2 sources (ou par l'éditeur), avant l'entrée au KEV
    window = NOW - dt.timedelta(hours=72)
    sans_cve = []  # articles qui parlent d'exploitation sans donner de numéro de CVE
    for src, url in NEWS.items():
        for a in rss(url):
            if a["date"] and a["date"] < window:
                continue
            ids, every, hit = exploited_cves(a["titre"], a["texte"])
            for cid in scanned_cves(a["titre"] + ". " + a["texte"]) - ids:
                SCANS.setdefault(cid, {"src": src, "titre": a["titre"][:200], "url": safe_url(a["url"]), "date": NOW.isoformat()})
            if not hit:
                continue
            text = a["titre"] + " " + a["texte"][:4000]
            for cid in ids:
                presse.setdefault(cid, {"sources": {}, "first": NOW.isoformat()})["sources"].setdefault(
                    src, {"titre": a["titre"][:200], "url": safe_url(a["url"])})
            if not every:
                sans_cve.append((src, a, text.lower()))
    for cid in list(presse):  # rapprochement par nom de produit
        keys = product_keys(cid)
        for src, a, low in sans_cve:
            if src not in presse[cid]["sources"] and any(re.search(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])", low) for k in keys):
                presse[cid]["sources"][src] = {"titre": a["titre"][:200], "url": safe_url(a["url"]), "par_produit": True}
    psirt_items = []
    for vendor, url in PSIRT.items():
        for a in rss(url):
            if (a["date"] and a["date"] < window) or a["titre"].lower().startswith("chromium"):
                continue
            text = a["titre"] + " " + a["texte"][:4000]
            cves = sorted(set(CVE_RE.findall(text)))
            ex_ids, _, exploited = exploited_cves(a["titre"], a["texte"])
            if exploited:
                for cid in sorted(ex_ids):
                    presse.setdefault(cid, {"sources": {}, "first": NOW.isoformat()})["sources"].setdefault(
                        f"avis {vendor}", {"titre": a["titre"][:200], "url": safe_url(a["url"]), "editeur": True})
            if vendor != "Microsoft":  # le flux Microsoft liste toutes les révisions : seules les exploitations comptent
                psirt_items.append((vendor, a, cves, exploited, text))
    for cid, p in list(presse.items()):
        if dt.datetime.fromisoformat(p["first"]) < NOW - dt.timedelta(days=7):
            del presse[cid]
            continue
        if f"PRESSE:{cid}" in seen or f"KEV:{cid}" in seen or cid in kev:
            continue
        srcs = list(p["sources"].items())
        if len(srcs) >= 2 or any(s.get("editeur") for _, s in srcs):
            prods = products(cid)
            g = groups.setdefault(("PRESSE", short_product(prods[0]) if prods else "Produit à confirmer"), {
                "niveau": "rouge", "cves": [], "why": "exploitation signalée par " + ", ".join(s for s, _ in srcs[:4]) + ", avant toute entrée au KEV.",
                "extra": {"source_url": srcs[0][1]["url"], "source_titre": srcs[0][1]["titre"]}})
            g["cves"].append(cid)
            seen.add(f"PRESSE:{cid}")

    # 🟠/🔴 EDITEUR : avis critiques Cisco / Fortinet
    for vendor, a, cves, exploited, text in psirt_items:
        key = f"EDITEUR:{vendor}:{(a['url'] or a['titre'])[-120:]}"
        if key in seen:
            continue
        if re.search(r"affecting cisco products", a["titre"], re.I) and not exploited:
            seen.add(key)
            continue  # faille d'un composant tiers (nginx, PHP, Java…) relayée par Cisco : pas une alerte Cisco
        crit = bool(re.search(r"\bcritical\b", text, re.I)) or any((best_metrics(c) or {}).get("score", 0) >= 9.0 for c in cves[:3])
        if not (crit or exploited):
            continue
        seen.add(key)
        if bootstrap:
            continue  # premier passage : on mémorise sans publier
        name = re.split(r"\s(?:Multiple\s)?(?:Vulnerabilit|Privilege|Remote|Denial|Command|Cross|Authentication|Arbitrary|Information|Improper|SQL|Path|Heap|Stack|Buffer|Use-after)", re.sub(r"^(Cisco|Fortinet)\s+", "", a["titre"]))[0]
        prod = f"{vendor} " + short_product(name)[:50]
        groups[("EDITEUR", key)] = {"niveau": "rouge" if exploited else "orange", "cves": cves[:6], "produit": prod,
                                    "why": f"avis {'signalant une exploitation' if exploited else 'critique'} publié par {vendor}.",
                                    "extra": {"ref": key.split(":", 2)[2][-60:], "source_url": safe_url(a["url"]), "source_titre": a["titre"][:200]}}

    # Construction : une alerte par produit et par type ; même produit, même type, même jour = alerte complétée
    allc = sorted({c for g in groups.values() for c in g["cves"]})
    ep = epss(allc) if allc else {}
    today = NOW.date().isoformat()
    for (kind, prod), g in groups.items():
        data = {}
        for c in g["cves"][:6]:
            data[c] = cve_info(c, nvd.get(c), kev.get(c) if kind == "KEV" else None, ep.get(c))
            if c in kev and not data[c].get("kev"):
                data[c]["kev"] = kev[c].get("dateAdded")
        it = make_item(kind, g["niveau"], g.get("produit", prod), g["cves"][:6], g["why"], data, g.get("extra"))
        twin = next((x for x in items + new if x.get("kind") == kind and x.get("produit") == it["produit"]
                     and x.get("date", "")[:10] == today and x.get("data") is not None and x is not it), None)
        if twin and kind != "EDITEUR":
            for c in it["cves"]:
                if c not in twin["cves"]:
                    twin["cves"].append(c)
                    twin["data"][c] = it["data"][c]
            twin["maj"], twin["maj_note"] = NOW.isoformat(), "CVE ajoutée(s) au regroupement"
            twin["title"], twin["html"] = title_of(twin), render(twin)
            continue
        new.append(it)

    # 🔴 CERT-FR
    for a in certfr_alerts():
        if f"ALE:{a['ref']}" in seen:
            continue
        seen.add(f"ALE:{a['ref']}")
        if bootstrap:
            continue
        t = certfr_title(a["url"], a["ref"])
        it = {"id": a["ref"], "kind": "CERT-FR", "niveau": "rouge", "produit": t[:80], "editeur": "CERT-FR", "cves": [], "data": {},
              "why": "nouvelle alerte du CERT-FR (ANSSI), réservée aux menaces critiques ou exploitées.", "date": NOW.isoformat(),
              "maj": None, "link": a["url"], "source_url": a["url"], "source_titre": f"{a['ref']} — {t}", "ref": a["ref"], "env": env_tags(t)}
        it["title"], it["html"] = f"🔴 Exploitée · {t[:90]} — {a['ref']} · CERT-FR", render(it)
        new.append(it)

    # 🟠 EPSS : forte hausse sur une CVE déjà suivie (alertes et bulletins récents)
    tracked = {c for x in items if x.get("date", "") >= (NOW - dt.timedelta(days=30)).isoformat() for c in x.get("cves", [])}
    for f in sorted((DATA / "data").glob("*.json"))[-14:]:
        tracked |= {c for v in load(f, {}).get("vulns", []) for c in v.get("cves", [])}
    tracked = sorted(c for c in tracked if f"EPSS:{c}" not in seen and c not in kev)
    week_ago = (NOW - dt.timedelta(days=7)).date().isoformat()
    for cid, r in epss(tracked, series=True).items():
        cur = float(r["epss"])
        old = sorted((x for x in r.get("time-series", []) if x.get("date", "") <= week_ago), key=lambda x: x["date"], reverse=True)
        if cur >= 0.5 and old and cur - float(old[0]["epss"]) >= 0.3:
            seen.add(f"EPSS:{cid}")
            prods = products(cid)
            new.append(make_item("EPSS", "orange", short_product(prods[0]) if prods else cid, [cid],
                                 f"EPSS passé de {fr_num(float(old[0]['epss']), 3)} à {fr_num(cur, 3)} en 7 jours : la faille devient une cible d'attaques.",
                                 {cid: cve_info(cid, ep=(cur, float(r["percentile"])))}))

    # Mise à jour des alertes des 7 derniers jours : CVSS, versions, EPSS, PoC, entrée au KEV
    recent = [x for x in items if x.get("data") and x.get("date", "") >= (NOW - dt.timedelta(days=7)).isoformat()]
    ep2 = epss([c for x in recent for c in x["cves"]]) if recent else {}
    for x in recent:
        notes = []
        for c in x["cves"]:
            d = x["data"].setdefault(c, {})
            if d.get("cvss") is None:
                met = best_metrics(c)
                if met:
                    d.update({"cvss": met["score"], "cvss_v": met["version"], "cvss_src": met.get("source"), "vector": met["vector"]})
                    notes.append(f"CVSS {fr_num(met['score'])} pour {c}")
            if not d.get("versions"):
                v = versions_of(c)
                if v:
                    d["versions"] = v
                    notes.append(f"versions touchées pour {c}")
            if d.get("epss") is None and c in ep2:
                d["epss"], d["pct"] = ep2[c]
                notes.append(f"EPSS {fr_num(ep2[c][0], 3)} pour {c}")
            if not d.get("poc"):
                pc = poc_count(c)
                if pc:
                    d["poc"] = pc
                    notes.append(f"PoC public pour {c}")
            if not d.get("kev") and c in kev:
                d["kev"] = kev[c].get("dateAdded")
                notes.append(f"{c} entrée au KEV")
            if d.get("ssvc") != "active":
                sv = ssvc_of(c)
                if sv and sv != d.get("ssvc"):
                    d["ssvc"] = sv
                    notes.append(f"CISA évalue l'exploitation de {c} : {sv}")
            if not d.get("scans") and c in SCANS:
                d["scans"] = SCANS[c]
                notes.append(f"scans observés pour {c} ({SCANS[c].get('src')})")
        if notes:
            x["maj"], x["maj_note"] = NOW.isoformat(), " ; ".join(notes)
            x["title"], x["html"] = title_of(x), render(x)

    known = {i["id"] for i in items}
    items = [it for it in new if it["id"] not in known] + items
    items.sort(key=lambda x: x.get("date", ""), reverse=True)
    archive(items[60:])
    items = items[:60]

    state = {"last": NOW.isoformat(), "seen": sorted(seen)[-8000:], "presse": presse, "scans": SCANS, "log": LOG[-10:]}
    STATE.write_text(json.dumps(state, ensure_ascii=False, indent=0), encoding="utf-8")
    ITEMS.write_text(json.dumps(items, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{len(new)} nouvelle(s) alerte(s) ; {len(items)} dans le flux ; erreurs : {LOG or 'aucune'}")


def archive(old):
    """Les alertes qui sortent du flux sont conservées par mois dans critique/archive/AAAA-MM.json."""
    if not old:
        return
    ARCH.mkdir(exist_ok=True)
    by_month = {}
    for it in old:
        by_month.setdefault(it.get("date", "")[:7] or "inconnu", []).append(it)
    for month, lst in by_month.items():
        p = ARCH / f"{month}.json"
        cur = load(p, [])
        ids = {x["id"] for x in cur}
        cur = sorted(cur + [x for x in lst if x["id"] not in ids], key=lambda x: x.get("date", ""), reverse=True)
        p.write_text(json.dumps(cur, ensure_ascii=False, indent=1), encoding="utf-8")
    (ARCH / "index.json").write_text(json.dumps(sorted((p.stem for p in ARCH.glob("????-??.json")), reverse=True)), encoding="utf-8")


def write_feed(items, path):
    """Flux RSS des alertes (appelé par le robot de publication avec des alertes déjà assainies)."""
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/" xmlns:atom="http://www.w3.org/2005/Atom">',
           "<channel>", "<title>CVE critiques — alertes</title>", f"<link>{BASE}</link>",
           f'<atom:link href="{BASE}critique.xml" rel="self" type="application/rss+xml"/>',
           "<description>🔴 failles exploitées (KEV, CERT-FR, exploitation signalée, avis éditeur) et 🟠 failles critiques "
           "(nouvelles CVE CVSS ≥ 9 sur produits surveillés, hausse de l'EPSS).</description>",
           "<language>fr-fr</language>", "<copyright>TLP:CLEAR — diffusion libre</copyright>", "<ttl>20</ttl>", f"<lastBuildDate>{format_datetime(NOW)}</lastBuildDate>"]
    for it in items:
        out += ["<item>", f"<title>{e(it['title'])}</title>", f"<link>{e(it['link'])}</link>",
                f'<guid isPermaLink="false">critique-{e(it["id"])}</guid>',
                f"<pubDate>{format_datetime(dt.datetime.fromisoformat(it['date']))}</pubDate>",
                f"<category>{e(it['kind'])}</category>", f"<category>{'exploitée' if it.get('niveau') == 'rouge' else 'critique'}</category>",
                "<content:encoded><![CDATA[" + it["html"].replace("]]>", "]]&gt;") + "]]></content:encoded>", "</item>"]
    out += ["</channel>", "</rss>", ""]
    pathlib.Path(path).write_text("\n".join(out), encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())

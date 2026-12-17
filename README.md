# veille-cti — Veille cybersécurité en français

Deux flux RSS pour suivre l'actualité cyber sans se noyer dans des dizaines de flux bruts :

| Flux | Rythme | Pour quoi faire | Adresse |
|---|---|---|---|
| **Bulletin CTI quotidien** | 1 fois par jour, vers 6h35 (heure de Paris) | Lire en 10-15 min ce qui compte depuis la veille, trié, expliqué et dédoublonné | `https://theophanelg.github.io/veille-cti/feed.xml` |
| **CVE critiques — alertes** | Plusieurs fois par jour (robot GitHub, passages planifiés toutes les 20 min mais souvent espacés par GitHub) + à chaque bulletin | Être prévenu dès qu'une faille critique apparaît ou est exploitée | `https://theophanelg.github.io/veille-cti/critique.xml` |

Les deux sont aussi consultables dans une interface web installable : **https://theophanelg.github.io/veille-cti/**

Contenu public, marqué **TLP:CLEAR** : il ne repose que sur des sources ouvertes et peut être partagé librement.

---

## 1. Le bulletin CTI quotidien (`feed.xml`)

### À quoi il sert
Remplacer la lecture de 10 flux RSS bruts par **un seul article par jour**, rédigé comme le bulletin du matin d'une équipe SOC / CERT / CTI (*daily threat intelligence brief*). Les informations sont regroupées par incident, les doublons fusionnés, et chaque sujet dit **ce qui s'est passé, comment, pourquoi c'est important et quoi faire**.

### Ce que contient chaque article
Le titre résume la journée : `🟠 Élevé · lun. 23 nov. — VMware vCenter, Apache Roller, F5 BIG-IP`.

1. **Niveau de menace du jour** : 🟢 Faible · 🟡 Modéré · 🟠 Élevé · 🔴 Critique, **calculé par des règles fixes** (Critique : nouvelle alerte CERT-FR ou faille exploitée au KEV sur un équipement exposé à Internet ; Élevé : au moins une faille P1 ; Modéré : failles P2 ou incident visant la France ; Faible : rien de notable), avec la règle appliquée et le **temps de lecture**.
2. **L'essentiel (BLUF, *Bottom Line Up Front*)** : 3 à 5 points, le plus urgent en premier, chacun avec l'action attendue.
3. **La semaine écoulée** (le lundi) : 3 à 5 points de synthèse, la tendance, et les statistiques des 7 jours (niveau de chaque jour, failles P1, CVE au KEV, victimes ransomware françaises, groupes les plus actifs, CVE récurrentes).
4. **Postes de travail** : failles qui touchent les postes de tout le monde — Linux (toutes distributions : noyau et composants communs), Windows et navigateurs — avec l'action de mise à jour à appliquer (sources : oss-security, Microsoft MSRC, CERT-FR).
5. **Vulnérabilités**, classées par priorité :
   - 🔴 **P1** : exploitée activement (CISA KEV, éditeur ou CERT) ou CVSS ≥ 9 avec PoC public sur un produit exposé à Internet ;
   - 🟠 **P2** : CVSS ≥ 7 ou EPSS ≥ 0,1, sans exploitation confirmée ;
   - ⚪ **P3** : le reste qui mérite d'être connu.

   Pour chaque faille : CVE, score **CVSS** (gravité), **EPSS** (probabilité d'exploitation sous 30 jours), présence au **KEV**, **PoC public** (nombre de dépôts GitHub référencés par l'index [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub), non vérifiés). Au plus 5 fiches détaillées **Quoi ? / Comment ? / Pourquoi c'est important ?** avec **Détecter** et **Corriger** ; si une alerte « CVE critique » a déjà été envoyée pour la faille, un lien l'indique.
6. **Suivi** : ce qui a changé sur les sujets des jours précédents, et les **échéances KEV** des 7 prochains jours.
7. **Menaces & campagnes** (8 au plus) : APT, ransomware, malware, phishing, avec attribution et **niveau de confiance**, et les techniques **MITRE ATT&CK**.
8. **Ransomware — France** : victimes françaises revendiquées sur les sites de fuite, et groupes les plus actifs de la période.
9. **Fuites de données** : France d'abord, puis international (dont les ajouts Have I Been Pwned).
10. **En bref** : les faits secondaires, une ligne chacun.
11. **IOC** notables (extraits des analyses du SANS ISC), toujours **défangés** (`hxxp://`, `exemple[.]com`).
12. **Réglementaire & institutionnel** : ANSSI, CNIL, NIS2, sanctions, démantèlements.
13. **Concepts à approfondir** : 3 à 5 notions techniques croisées dans l'actualité du jour, chacune expliquée : ce que c'est, comment ça fonctionne, et où elle apparaît dans le bulletin.

### Sources consultées
BleepingComputer · The Hacker News · The Record · SecurityWeek · ZATAZ · LeMagIT · Next · Numerama (Cyberguerre) · pré-annonces de sécurité PHP, Node.js, OpenSSL (et Go via oss-security) · CERT-FR (alertes, avis, actualités, CTI) · oss-security (Openwall) · Microsoft MSRC · Cisco PSIRT · Fortinet PSIRT · PoC-in-GitHub · CISA KEV · NVD · FIRST EPSS · ransomware.live · Have I Been Pwned · Bonjour La Fuite · SANS Internet Storm Center.

### Règles de rédaction
- Aucun chiffre, CVE, score ou attribution inventé : une donnée introuvable est notée `N/A`.
- Une fuite revendiquée mais non confirmée est marquée **« Non vérifiée »** ; une info rapportée par une seule source, **« (non confirmé) »**.
- Pas de marketing, de « top 10 », d'articles sponsorisés ni de levées de fonds.
- Chaque information renvoie vers son article source.
- Les sources indisponibles ce jour-là sont listées en bas de l'article.

---

## 2. Les alertes CVE critiques (`critique.xml`)

### À quoi il sert
Ne pas attendre le bulletin du lendemain quand une faille majeure sort, du type *React2Shell*, *Log4Shell* ou un zero-day Fortinet/Ivanti. Un robot (GitHub Actions, sans IA) vérifie les sources **plusieurs fois par jour** (passages planifiés toutes les 20 minutes, que GitHub espace souvent de plusieurs heures, plus un passage à chaque bulletin du matin) et publie **une alerte par CVE**, uniquement quand elle mérite une attention immédiate.

### Ce qui déclenche une alerte
Deux niveaux : **🔴 Exploitée** (à traiter en priorité) et **🟠 Critique** (grave, mais pas d'exploitation connue).

| Niveau | Type | Déclencheur |
|---|---|---|
| 🔴 | **KEV** | La CVE vient d'être ajoutée au catalogue **CISA Known Exploited Vulnerabilities** (site de la CISA et sa copie GitHub) : exploitation confirmée. |
| 🔴 | **CERT-FR** | Le CERT-FR (ANSSI) publie une nouvelle **alerte** (`CERTFR-AAAA-ALE-NNN`). |
| 🔴 | **Exploitation signalée** | Une CVE est décrite comme exploitée ou « zero-day » par **au moins 2 sources** de presse (BleepingComputer, The Hacker News, SecurityWeek, The Record, SANS ISC), ou par un avis de l'éditeur, **avant son entrée au KEV**. Un article qui ne cite pas le numéro est rattaché par le nom du produit. |
| 🟠 / 🔴 | **Avis éditeur** | Avis **critique** de Cisco ou Fortinet (🔴 s'il signale une exploitation). Les avis Cisco sur des composants tiers (nginx, PHP, Java…) sont écartés. |
| 🟠 | **Nouvelle CVE** | CVE **publiée depuis moins de 14 jours**, **CVSS ≥ 9**, exploitable **par le réseau sans authentification**, dont le **produit touché** figure dans la [liste de surveillance](critique/watchlist.txt). Le produit est lu dans les données officielles (CVE List, CPE), jamais dans le texte de la description. |
| 🟠 | **EPSS en hausse** | Une CVE déjà suivie (alertes et bulletins récents) dont l'EPSS dépasse 0,5 après une hausse d'au moins 0,3 en 7 jours. |

Les plugins et thèmes WordPress, Joomla ou Drupal sont exclus des « nouvelles CVE ». Les failles d'un **même produit**, du même type et du même jour sont **regroupées** en une seule alerte (`CVE-… +2`).

### Ce que contient chaque alerte
Titre : `🔴 Exploitée · Mitel MiCollab — CVE-2026-133323 +2 · KEV · CVSS 10,0`

- la raison de l'alerte (et le lien vers l'article ou l'avis à l'origine) ;
- pour chaque CVE : CVSS (NVD, ou score de l'éditeur dès la publication si la NVD n'a pas encore noté), EPSS, date d'ajout au KEV, **PoC publics** (index PoC-in-GitHub, non vérifiés) ;
- les **versions touchées** et la version corrigée ;
- le vecteur CVSS et la description officielle (en anglais) ;
- pour le KEV : action exigée par la CISA, échéance fédérale, usage connu par des ransomwares ;
- les liens de référence.

**Mises à jour** : pendant 7 jours, chaque alerte est complétée (CVSS, EPSS, versions, PoC, entrée au KEV) avec la mention « mis à jour ».
**Archive** : au-delà des 60 alertes du flux, les plus anciennes sont conservées par mois (branche `donnees`), consultables depuis l'interface.
**Fréquence** : plusieurs passages par jour (planning GitHub, souvent espacé) et un passage à chaque bulletin du matin.

### Ajuster le filtre
Modifier [`critique/watchlist.txt`](critique/watchlist.txt) : un éditeur ou produit par ligne. Le robot relit la liste à chaque passage.

---

## 3. S'abonner et lire

| Où | Comment |
|---|---|
| **NetNewsWire** (iPhone, iPad, Mac) | *Fichier → Nouveau flux* (ou **+**), coller l'adresse du flux. |
| **Feedly, Inoreader** (Windows, Linux, Android, web) | Ajouter un flux, coller l'adresse. La lecture est synchronisée entre appareils. |
| **Obsidian** | Plugin RSS (*RSS Reader*, *RSS Dashboard*…) avec l'adresse du flux, ou plugin *Obsidian Git* sur la branche [`obsidian`](../../tree/obsidian) : une note par jour (texte neutralisé) avec métadonnées (`date`, `niveau`, `cves`) et callouts colorés. |
| **Interface web** | https://theophanelg.github.io/veille-cti/ : onglets *Bulletins* (par semaine, recherche, filtres, favoris, non lus) et *CVE critiques* (alertes en direct, filtres 🔴/🟠, type, éditeur, « Postes de travail », archive). |
| **Comme une application** | iPhone : Safari → Partager → *Sur l'écran d'accueil*. Android : Chrome → *Installer l'application*. PC : Chrome ou Edge → icône d'installation dans la barre d'adresse. |

Chaque bulletin a aussi une adresse directe : `…/veille-cti/#2026-11-23`, et chaque alerte : `…/veille-cti/#c-KEV-CVE-2026-76466`.

---

## 4. Fonctionnement technique

```
Branche main (code, verrouillée : seul le propriétaire peut y écrire)
  scripts/ · template.html · assets/ · .github/workflows/ · critique/watchlist.txt

Branche donnees (données non fiables, écrites par la tâche et les robots)
  data/AAAA-MM-JJ.json   ← tâche Claude du matin (6h35)
  raw/AAAA-MM-JJ.json    ← robot « Collecte du bulletin » (lancé par la tâche)
  critique/              ← robot « CVE critiques » (alertes, état, archive)

Robot « Publication du site » (code de main uniquement)
  valide donnees → régénère tout le site → déploie GitHub Pages (autorisé depuis main seulement)
  → notes Obsidian neutralisées dans la branche obsidian
```

| Fichier (branche main) | Rôle |
|---|---|
| `scripts/build.py` | Valide les données et génère le site (pages, flux RSS, interface, notes Obsidian) — bibliothèque standard Python uniquement |
| `scripts/collecte.py` | Robot de collecte des sources du bulletin |
| `scripts/critique.py` | Robot des alertes CVE critiques |
| `template.html`, `scripts/index_template.html`, `assets/` | Mise en page, interface, scripts et polices (hébergées localement) |
| `.github/workflows/` | Robots : collecte, CVE critiques, publication |
| `critique/watchlist.txt` | Produits surveillés |

Générer le site en local : `python3 scripts/build.py --donnees <copie de la branche donnees> --sortie _site`

---

## 5. Sécurité

- **Séparation du code et des données.** Tout ce qui vient de l'extérieur (articles, CVE, revendications) et tout ce qu'écrivent la tâche Claude et les robots va dans la branche `donnees`. Rien n'y est publié tel quel : le robot de publication, dont le code est sur `main`, valide et régénère tout le site. Une page HTML déposée ailleurs n'est jamais servie.
- **Déploiement réservé à `main`.** GitHub Pages est publié par GitHub Actions, et l'environnement `github-pages` n'accepte que la branche `main`, verrouillée par une règle de dépôt (seul le propriétaire peut y écrire ; ni réécriture d'historique ni suppression).
- **Validation stricte des bulletins** : clés connues uniquement, aucun HTML actif, aucune syntaxe Obsidian active (blocs de code, `[[…]]`, `obsidian://`, Templater), liens `http(s)` uniquement, aucun lien direct vers un dépôt de PoC, identifiants CVE vérifiés, longueurs bornées. Un fichier invalide est écarté, le reste du site est publié.
- **Alertes CVE** : HTML régénéré à partir des données structurées (ou assaini par liste blanche), affiché dans un cadre isolé (`sandbox`) sans droit d'exécuter de script.
- **Pages** : politique de sécurité du contenu sans script intégré (`script-src 'self'`), refus d'affichage dans le cadre d'un autre site, `no-referrer`, polices hébergées localement (aucun appel à Google).
- **Robots** : actions GitHub figées par empreinte (SHA), mises à jour proposées par Dependabot ; jetons limités au strict nécessaire ; téléchargements plafonnés et flux XML à entités refusés.
- **Données personnelles limitées** : statistiques ransomware mondiales sans nom de victime, aucune description de victime, extraits d'articles de 400 caractères au plus, `raw/` conservé 7 jours.
- **Aucun secret** dans le dépôt ; secret scanning activé.

Signaler une erreur ou un contenu à retirer : via le profil GitHub du propriétaire.

## 6. Crédits
Données : [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [NVD (NIST)](https://nvd.nist.gov/) · [EPSS (FIRST)](https://www.first.org/epss/) · [CERT-FR (ANSSI)](https://cert.cyber.gouv.fr/) · [ransomware.live](https://www.ransomware.live/) · [Bonjour La Fuite](https://bonjourlafuite.eu.org/) · [Have I Been Pwned](https://haveibeenpwned.com/) · [MITRE ATT&CK](https://attack.mitre.org/). Les articles cités restent la propriété de leurs éditeurs ; seuls des titres, liens et extraits courts sont repris.

---

## Avertissement
Bulletin produit automatiquement à partir de sources publiques, à des fins de veille et d'apprentissage. Il peut contenir des erreurs ou des omissions : vérifier les informations auprès des sources citées (éditeurs, CERT-FR, CISA) avant toute décision opérationnelle.

# SOURCES

Une source n'est collectée que si son statut est `validated`. Le statut est fixé par un mainteneur
après lecture des conditions d'usage sur les pages officielles listées ci-dessous.
Statuts possibles : `to verify`, `validated`, `rejected`.

| name | URL | type | license or terms of use | reuse allowed | attribution | status (to verify / validated / rejected) | check date |
|---|---|---|---|---|---|---|---|
| ransomware.live | https://www.ransomware.live/ | agrégateur de revendications | CGU ransomware.live (https://www.ransomware.live/t&c) | oui, usage non commercial avec attribution ; pas de republication des données brutes ni de redistribution sous forme d'API ou de flux | « Source : Ransomware.live » avec lien vers https://www.ransomware.live sur chaque page affichant ces données | validated | 2026-10-17 |
| CERT-FR | https://www.cert.ssi.gouv.fr/ | autorité publique | Licence Ouverte / Open Licence 2.0 (etalab-2.0), sauf mention contraire | oui, y compris commercial, sous réserve d'attribution ; pas d'usage du logo ANSSI ; pas de framing | « Source : CERT-FR (ANSSI) », lien vers l'avis ou l'alerte d'origine et date de dernière mise à jour | validated | 2026-10-17 |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | catalogue de vulnérabilités | Creative Commons Zero 1.0 (CC0) | oui, sans restriction ; pas d'usage du logo CISA ni du sceau DHS, pas d'allégation d'approbation | non exigée ; on cite « Source : CISA Known Exploited Vulnerabilities Catalog » par transparence | validated | 2026-10-17 |
| NVD CVE API | https://nvd.nist.gov/developers/vulnerabilities | catalogue de vulnérabilités | Conditions d'utilisation et limites de débit à vérifier | à vérifier | « Source : NVD », avec lien vers la fiche CVE | to verify | 2026-12-05 |
| MISP CIRCL OSINT | https://www.circl.lu/doc/misp/feed-osint/manifest.json | flux MISP Core JSON | Conditions de redistribution et volume à vérifier | à vérifier | « Source : CIRCL OSINT Feed », avec lien vers l'événement | to verify | 2026-12-05 |
| MISP CERT-FR TLP:CLEAR | https://misp.cert.ssi.gouv.fr/feed-misp/manifest.json | flux MISP Core JSON | Disponibilité du manifeste, périmètre TLP:CLEAR et licence à vérifier | à vérifier | « Source : CERT-FR », avec lien vers l'événement | to verify | 2026-12-05 |
| EUVD ENISA | https://euvdservices.enisa.europa.eu/api/search | API de vulnérabilités | Conditions de réutilisation et limites à vérifier | à vérifier | « Source : EUVD (ENISA) », avec lien vers l'enregistrement | to verify | 2026-12-05 |
| CERT-EU Advisories | https://cert.europa.eu/publications/security-advisories-rss | flux RSS d'avis institutionnels | Conditions de réutilisation à vérifier | à vérifier | « Source : CERT-EU », avec lien vers la publication | to verify | 2026-12-05 |
| API Recherche d’entreprises | https://recherche-entreprises.api.gouv.fr/docs | API officielle de recherche d'entreprises | Licence, conditions de réutilisation et attribution à confirmer | à confirmer | À définir après confirmation des conditions | to verify | 2026-12-05 |
| API INSEE Sirene v3 | https://api.insee.fr/catalogue/site/themes/wso2/subthemes/insee/pages/item-info.jag?name=Sirene | API Sirene via OAuth2 | Conditions de réutilisation et authentification à vérifier | à vérifier | À confirmer selon les conditions officielles | to verify | 2026-12-05 |
| API Géoplateforme IGN | https://data.geopf.fr/geocodage/openapi | Géocodage BAN et points d'intérêt | Quota public vérifié; conditions de réutilisation et règles d'attribution à confirmer | à confirmer | Attribution à préciser après lecture des CGU | to verify | 2026-12-05 |

## Détail des vérifications

### ransomware.live

- **Pages lues** :
  - Conditions générales : https://www.ransomware.live/t&c
  - Avertissement et mentions légales : https://www.ransomware.live/disclaimer
  - Présentation de l'API : https://www.ransomware.live/api
  - Documentation API PRO : https://api-pro.ransomware.live/docs
- **Usage non commercial** (§ 5.1) : les données sont librement utilisables pour la recherche,
  la sensibilisation et les projets open source, sans accord préalable, **à condition**
  d'attribuer la source et de respecter les règles d'usage équitable (§ 4).
- **Usage commercial** (§ 5.2) : interdit sans accord écrit. ThreatMap n'est pas commercial ;
  toute évolution commerciale exigera un accord.
- **Accès** (§ 3) : l'API recommandée est `api-pro.ransomware.live` avec une clé personnelle
  gratuite (en-tête `X-API-KEY`). L'ancienne API `api.ransomware.live` (v2, sans clé) est
  présentée comme réservée à un **usage personnel** et limitée à 1 requête/minute par point
  d'accès. → Le collecteur utilise l'API PRO, clé fournie par variable d'environnement.
- **Usage équitable** (§ 4) : les données sont mises en cache 30 minutes, donc il ne faut pas
  interroger plus souvent. Interdiction de relayer les requêtes des utilisateurs finaux, de
  **redistribuer les données sous forme d'API ou de flux**, de **publier les données brutes**
  (« API, fichier ou autre ») et d'imiter le site.
  → ThreatMap ne publie que des incidents **dérivés et enrichis** (champs sélectionnés,
  rattachement Sirene, localisation à la commune, statut de vérification), jamais la réponse
  brute. Les réponses HTTP ne sont pas archivées. Seules les métadonnées filtrées sont stockées.
- **Attribution** (§ 6) : « Source : Ransomware.live » avec lien, sur chaque page ou interface
  affichant ces données.
- **Pas de garantie** (§ 7) : l'inclusion d'une victime ne vaut pas confirmation, ce qui est
  cohérent avec la règle « revendiqué n'est pas confirmé ».
- **Point d'attention** : la publication d'un fichier statique `incidents.geojson` lu par le
  site pourrait être assimilée à un « flux » par le mainteneur de ransomware.live. Il est
  recommandé de **demander une confirmation écrite** via https://www.ransomware.live/support
  avant la mise en ligne publique (T18).

### CERT-FR

- **Pages lues** :
  - Mentions légales : https://www.cert.ssi.gouv.fr/mentions-legales/
  - API : https://www.cert.ssi.gouv.fr/openapi
  - Politique de partage (TLP/PAP) : https://www.cert.ssi.gouv.fr/politique-partage/
- Le site redirige désormais vers `https://cert.cyber.gouv.fr/` ; les flux et pages restent
  accessibles par les anciennes adresses.
- **Licence** : « Sauf mention explicite contraire, les contenus présents sur le site internet
  du CERT-FR sont couverts par la Licence ouverte / open licence, version 2.0 ». La Licence
  Ouverte autorise la reproduction, la redistribution et l'adaptation, y compris à des fins
  commerciales, **sous réserve de mentionner la paternité** (source et date de dernière mise
  à jour).
- **Restrictions** : le logo ANSSI est une marque déposée (pas d'utilisation sans
  autorisation) ; pas d'imbrication des pages dans un autre site (framing) ; la reprise ne
  vaut pas approbation par l'ANSSI.
- **Choix du projet** : on ne stocke que le titre, le lien, la date et un court extrait. On
  ne copie jamais un avis en entier, même si la licence le permettrait.
- **Accès** : flux RSS publics (`/feed/`, `/alerte/feed/`, `/avis/feed/`) et API JSON sans
  authentification (`/alerte/json/`, `/avis/json/`).

### CISA KEV

- **Pages lues** :
  - Dépôt officiel des données : https://github.com/cisagov/kev-data (README, section
    « Licensing », et fichier LICENSE)
  - Fichier JSON : https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  - Schéma JSON : https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json
- **Licence** : « The KEV database is distributed under the Creative Commons 0 1.0 License »,
  et le README précise qu'elle est identique à la licence publiée sur
  https://www.cisa.gov/sites/default/files/licenses/kev/license.txt.
- **Restrictions** : pas d'utilisation du logo CISA ni du sceau DHS, pas de présentation
  laissant croire à une approbation ; les liens tiers présents dans le champ `notes`
  relèvent des conditions de leurs propres sites.
- **Note** : les pages `cisa.gov` en HTML (catalogue, licence) renvoient une erreur 403 aux
  clients automatisés. La licence a été lue sur le dépôt GitHub officiel `cisagov`. **À
  relire dans un navigateur** par le mainteneur.

## Données de référence (non collectées)

| Donnée | Lien | Licence | Attribution | Vérifié le |
|---|---|---|---|---|
| Contours des départements (Etalab 2025, simplifiés à 1 000 m) | https://www.data.gouv.fr/datasets/contours-administratifs | ODbL (métadonnées data.gouv.fr) | « Contours : Etalab, © contributeurs OpenStreetMap (ODbL) », affichée sur la carte | 2026-10-17 |
| Leaflet 1.9.3 | https://github.com/Leaflet/Leaflet | BSD-2-Clause | `web/vendor/leaflet/LICENSE.txt` | 2026-12-05 |
| Folium 0.19.5 | https://github.com/python-visualization/folium | MIT | Métadonnées de la version verrouillée dans `uv.lock` | 2026-12-05 |

## Grille d'audit opérationnel & quotas OSINT

### Audit des sources intégrées au dépôt

| Source | Licence / CGU | Type d'accès | Quota / Cadence configurée | Statut opérationnel |
|---|---|---|---|---|
| ransomware.live | CGU ransomware.live (usage non commercial, pas de republication brute) | Clé API PRO (`X-API-KEY`) | Cadence minimale 1 800 s (30 min), délai HTTP poli | Validé (collecteur actif) |
| CERT-FR | Licence Ouverte 2.0 (`etalab-2.0`) | Flux RSS publics | Délai poli ≥ 1 s + revalidation conditionnelle | Validé (collecteur actif) |
| CISA KEV | CC0 1.0 (Public Domain) | JSON REST + miroir GitHub | Délai poli ≥ 1 s + ETag / Last-Modified | Validé (collecteur actif) |
| NVD CVE API | Conditions NVD API 2.0 à vérifier | REST API (clé optionnelle `NVD_API_KEY`) | Cadence 7 200 s, pause 6 s sans clé | En attente (`to verify`) |
| MISP CIRCL OSINT | Conditions MISP CIRCL OSINT à vérifier | Flux JSON (`manifest.json`) | Cadence 1 800 s, marge `If-Modified-Since` 24 h | En attente (`to verify`) |
| MISP CERT-FR TLP:CLEAR | Conditions TLP:CLEAR CERT-FR à vérifier | Flux JSON (`manifest.json`) | Cadence 1 800 s, métadonnées publiques uniquement | En attente (`to verify`) |
| EUVD ENISA | Conditions EUVD ENISA à vérifier | API REST paginée | Cadence 3 600 s | En attente (`to verify`) |
| CERT-EU Advisories | Conditions CERT-EU à vérifier | Flux RSS public | Cadence 3 600 s, filtrage domaine `cert.europa.eu` | En attente (`to verify`) |
| API Recherche d’entreprises | Conditions API publique Etalab à confirmer | REST JSON sans clé | Délai ≥ 0,2 s + cache SQLite 30 j | En attente (`to verify`) |
| API INSEE Sirene v3 | Conditions INSEE Sirene à vérifier | OAuth2 (`INSEE_CLIENT_ID` / `INSEE_CLIENT_SECRET`) | Repli unitaire sur SIREN uniquement | En attente (`to verify`) |
| API Géoplateforme IGN | Conditions Géoplateforme IGN à confirmer | REST GeoJSON sans clé | Quota ≤ 40 req/s (`GEOCODING_MIN_INTERVAL = 0.025 s`) + cache 30 j | En attente (`to verify`) |

### Grille d'évaluation OSINT de référence (sources externes admissibles)

| Source | Licence / CGU | Type d'accès | Quota d'appels | Statut opérationnel |
|---|---|---|---|---|
| AbuseIPDB | API v2 (Freemium) | Clé API | 1 000 req/jour | Référence documentée (non collectée tant qu'absente du tableau principal) |
| URLhaus | CC0 (Public Domain) | REST / Batch | Illimité | Référence documentée (non collectée tant qu'absente du tableau principal) |
| ThreatFox | CC0 (Public Domain) | REST Export | Illimité | Référence documentée (non collectée tant qu'absente du tableau principal) |
| OpenPhish | Usage académique/communautaire | RSS / Plain text | 12 req/heure | Référence documentée (non collectée tant qu'absente du tableau principal) |

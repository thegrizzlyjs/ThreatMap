# SOURCES

Une source n'est collectée que si son statut est `validated`. Le statut est fixé par un mainteneur
après lecture des conditions d'usage sur les pages officielles listées ci-dessous.
Statuts possibles : `to verify`, `validated`, `rejected`.

| name | URL | type | license or terms of use | reuse allowed | attribution | status (to verify / validated / rejected) | check date |
|---|---|---|---|---|---|---|---|
| ransomware.live | https://www.ransomware.live/ | agrégateur de revendications | CGU ransomware.live (https://www.ransomware.live/t&c) | oui, usage non commercial avec attribution ; pas de republication des données brutes ni de redistribution sous forme d'API ou de flux | « Source : Ransomware.live » avec lien vers https://www.ransomware.live sur chaque page affichant ces données | validated | 2026-12-22 |
| CERT-FR | https://www.cert.ssi.gouv.fr/ | autorité publique | Licence Ouverte / Open Licence 2.0 (etalab-2.0), sauf mention contraire | oui, y compris commercial, sous réserve d'attribution ; pas d'usage du logo ANSSI ; pas de framing | « Source : CERT-FR (ANSSI) », lien vers l'avis ou l'alerte d'origine et date de dernière mise à jour | validated | 2026-10-17 |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | catalogue de vulnérabilités | Creative Commons Zero 1.0 (CC0) | oui, sans restriction ; pas d'usage du logo CISA ni du sceau DHS, pas d'allégation d'approbation | non exigée ; on cite « Source : CISA Known Exploited Vulnerabilities Catalog » par transparence | validated | 2026-10-17 |
| NVD CVE API | https://nvd.nist.gov/developers/vulnerabilities | CVE récentes | NIST, politique de réutilisation des données | Métadonnées datées avec attribution | NIST NVD, sélection et normalisation par ThreatMap | validated | 2026-12-22 |
| MISP CIRCL OSINT | https://www.circl.lu/doc/misp/feed-osint/ | Statistiques de manifeste | Aucun droit général présumé sur les événements tiers | Comptage de fiches publiques uniquement | CIRCL, calcul ThreatMap par date | validated | 2026-12-22 |
| MISP CERT-FR TLP:CLEAR | https://misp.cert.ssi.gouv.fr/feed-misp/ | Statistiques de manifeste | Licence Ouverte 2.0 et politique de partage CERT-FR | Comptage de fiches publiques uniquement | CERT-FR (ANSSI), calcul ThreatMap par date | validated | 2026-12-22 |
| EUVD ENISA | https://euvd.enisa.europa.eu/apidoc | Vulnérabilités européennes | Reproduction avec attribution hors contenus tiers | Identifiants, dates et renvois | ENISA EUVD, sélection ThreatMap | validated | 2026-12-22 |
| CERT-EU Advisories | https://cert.europa.eu/publications/security-advisories-rss | Avis européens | CC BY 4.0 sauf indication contraire | Métadonnées avec attribution et mention des adaptations | CERT-EU, avis indexés et dates normalisées par ThreatMap | validated | 2026-12-22 |
| API Recherche d’entreprises | https://recherche-entreprises.api.gouv.fr/docs/ | Répertoire légal | Sirene, Licence Ouverte 2.0 | Personnes morales actives diffusibles | DINUM, Insee Sirene | validated | 2026-12-22 |
| API Géoplateforme IGN | https://data.geopf.fr/geocodage/openapi | Géocodage communal | BAN, Licence Ouverte 2.0 | Commune uniquement | IGN, Base Adresse Nationale | validated | 2026-12-22 |
| API INSEE Sirene v3 | https://api.insee.fr/catalogue/site/themes/wso2/subthemes/insee/pages/item-info.jag?name=Sirene | API Sirene via OAuth2 | Conditions de réutilisation et authentification à vérifier | à vérifier | À confirmer selon les conditions officielles | to verify | 2026-12-05 |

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
  → Sur Heroku, seul le nombre de noms distincts du mois en France est publié avec le mois.
  Toutes les données individuelles restent en mémoire le temps du calcul. Les appels provenant
  des utilisateurs du site sont exclus. Le workflow limite les appels et aucun détail ni flux
  individuel de cette source n’est diffusé.
- **Attribution** (§ 6) : « Source : Ransomware.live » avec lien, sur chaque page ou interface
  affichant ces données.
- **Pas de garantie** (§ 7) : l'inclusion d'une victime ne vaut pas confirmation, ce qui est
  cohérent avec la règle « revendiqué n'est pas confirmé ».
- **Point d'attention** : la publication d'un fichier statique `incidents.geojson` lu par le
  site pourrait être assimilée à un « flux » par le mainteneur de ransomware.live. Il est
  recommandé de **demander une confirmation écrite** via https://www.ransomware.live/support
  avant toute publication individuelle. Revue du 22 décembre 2026 pour le seul comptage national.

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

## Périmètre vérifié le 22 décembre 2026

- [NIST](https://www.nist.gov/open/license), [NVD](https://doi.org/10.18434/M3436) et [accès](https://nvd.nist.gov/general/news/api-key-announcement). Sélection sur sept jours, 200 références au plus publiées, scores NIST uniquement, date de transformation dans generated_at. Clé facultative, une pause de six secondes entre pages. This product uses data from the NVD API but is not endorsed or certified by the NVD.
- [ENISA](https://www.enisa.europa.eu/about-enisa/legal-notice) et [CERT-EU](https://www.cert.europa.eu/legal-notice). Une page de 100 résultats EUVD et un flux RSS. Identifiants, dates, références CVE et liens officiels uniquement. Les textes tiers et logos sont exclus. [Licence des avis CERT-EU](https://creativecommons.org/licenses/by/4.0/).
- [Partage CERT-FR](https://cert.cyber.gouv.fr/politique-partage/), [mentions](https://cert.cyber.gouv.fr/mentions-legales/) et [politique CIRCL](https://www.circl.lu/opendata/). La licence générale de CIRCL ne garantit pas les droits sur chaque événement tiers. Validation limitée à la production de statistiques. Lire uniquement le manifeste sans cache de corps et compter les entrées explicitement TLP:CLEAR ou WHITE, sans autre restriction TLP ou PAP. Ne jamais télécharger les événements ni republier leurs attributs ou identifiants. Les totaux portent sur des fiches par source, avec recoupements possibles.
- [Répertoire DINUM](https://recherche-entreprises.api.gouv.fr/docs/), [Sirene](https://www.data.gouv.fr/datasets/base-sirene-des-entreprises-et-de-leurs-etablissements-siren-siret), [BAN](https://adresse.data.gouv.fr/decouvrir-la-BAN) et [IGN](https://www.data.gouv.fr/dataservices/api-geoplateforme-geocodage). Utiliser la recherche minimale sans dirigeants. Les plafonds annoncés sont de 7 requêtes par seconde et par IP pour DINUM (30 par ASN) et 50 par IP pour IGN. Le pipeline espace les appels d’au moins une seconde par hôte. Aucun siège précis dans les exports.
- Les validations concernent ce périmètre et ces conditions. Un changement de conditions ou un élargissement de la diffusion nécessite une nouvelle revue.

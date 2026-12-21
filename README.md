# ThreatMap France

ThreatMap présente des revendications publiques concernant des organisations françaises, des avis du CERT-FR et des vulnérabilités du catalogue CISA KEV. Le site statique ne nécessite aucun compte. Il ne contient ni cookie ni traceur. Les filtres et le thème de la console se partagent par URL.

## Lancer depuis la racine du dépôt

Le projet utilise uv, Python 3.11 ou supérieur (3.13 dans le dépôt) et Node.js 22 à jour. Exporter les variables utiles dans le shell ou le gestionnaire de secrets. Le fichier `.env.example` est une référence et ne se charge pas automatiquement.

```sh
uv sync --all-groups --locked
npm --prefix web ci
uv run python -m pipeline actualiser
npm run build
node web/scripts/serve-dist.mjs
```

Ouvrir [la console locale](http://127.0.0.1:4322/). La commande `npm run refresh` réunit actualisation, compilation et audit. Pour développer sur les exports existants, utiliser `npm --prefix web run dev`.

La commande `actualiser` enchaîne les sous-commandes `collecter`, `construire-incidents`, `exporter` et `valider-exportations`. Les échecs et les collectes ignorées sont journalisés par source. Une panne totale arrête la mise à jour. En cas de panne partielle, SQLite conserve les métadonnées déjà validées. La page Sources indique le dernier succès et le résultat de la dernière tentative.

## Sources et limites

Seules les sources marquées `validated` dans [SOURCES.md](SOURCES.md) sont autorisées. CERT-FR et CISA KEV sont publics. `RANSOMWARE_LIVE_API_KEY` permet la collecte PRO des revendications françaises, avec une cadence minimale de 30 minutes. Ne pas redistribuer le flux original. Confirmer les conditions de publication des fichiers dérivés avec Ransomware.live avant exposition publique de ces revendications.

Tant que les API de recherche d’entreprises et de géocodage IGN sont en attente, aucun rattachement automatique à une commune n’est exécuté. Seuls les centroïdes communaux de précision L2 sont cartographiés comme points. Un département connu sans point contribue à la choroplèthe. EUVD, MISP, NVD et CERT-EU restent en attente. Un compteur nul peut donc indiquer une absence de collecte.

Chaque revendication porte la mention `claimed by` et un statut. Un recoupement entre un avis CERT-FR et une CVE du KEV ne confirme aucune attaque contre une organisation. Le journal inclut toutes les revendications exportées et les 200 dernières publications de chaque catégorie institutionnelle. Les compteurs institutionnels couvrent le catalogue local complet.

## Stockage et publication

- `CYBERCARTE_DB_PATH` désigne la base SQLite WAL privée. Conserver cette base, ses migrations, le registre des exclusions et le journal d’audit entre exécutions. Conserver également la même clé secrète `THREATMAP_HMAC_KEY` pour retrouver les exclusions. La perte ou le remplacement de la clé nécessite une restauration avant reprise.
- `CYBERCARTE_DISABLED_SOURCES` permet de suspendre des collectes par noms séparés par des virgules. Les autres paramètres réseau figurent dans [.env.example](.env.example). Les réponses HTTP ne sont pas archivées. Le cache persistant des flux publics conserve leurs validateurs HTTP.
- `CYBERCARTE_EXPORT_DIR` vaut `web/data` par défaut. Les quatre fichiers `incidents.geojson`, `feed.json`, `stats.json` et `departements.geojson` sont validés puis remplacés atomiquement fichier par fichier. Un horodatage commun permet de refuser un lot mélangé. Les limites administratives proviennent du référentiel versionné dans `web/geo`.
- [sync_data.mjs](web/scripts/sync_data.mjs) valide les schémas, sources, identifiants, volumes et contours avant de remplacer `web/public/data`. Astro valide ensuite les collections avec Zod. Une absence de revendications produit une carte sans marqueurs et aucune fiche. Les tests hors ligne disposent seuls de réponses HTTP simulées.

## Déploiement direct sur Heroku-24

L’application `threatmap` utilise les buildpacks classiques `heroku/python` puis `heroku/nodejs`, dans cet ordre. Déployer la racine du dépôt. Python installe les dépendances verrouillées. Le [script de compilation](scripts/heroku-build.sh) lancé par `heroku-postbuild` collecte CERT-FR et CISA KEV dans une base temporaire, valide les quatre exports, installe les dépendances de `web/`, compile Astro puis audite le résultat. Le [Procfile](Procfile) démarre le serveur statique sur le port fourni par Heroku.

Chaque déploiement direct renouvelle les données. Le serveur lit uniquement `web/dist/`. La base temporaire disparaît après la compilation. Ne pas configurer `RANSOMWARE_LIVE_API_KEY` sur cette application. Le script refuse de publier des revendications sans registre des retraits persistant.

## Déploiement planifié sur Heroku Fir

Cette option nécessite une application Fir distincte de l’application classique Heroku-24. Le paquet statique ne contient ni le projet Python ni les scripts de compilation Node.js.

Le [workflow de publication](.github/workflows/actualiser.yml) cible la branche principale toutes les six heures à la minute 17 UTC et accepte un lancement manuel. Il nécessite un environnement GitHub protégé `production` et un runner Linux isolé portant le label `threatmap-production`. Réserver ce runner au workflow de confiance, sans accès depuis des pull requests, et conserver les données hors du répertoire de checkout. Le runner utilise Bash, curl, jq, tar et un volume privé persistant.

1. Configurer les variables GitHub `HEROKU_APP_NAME` et `CYBERCARTE_DB_PATH` (chemin absolu du volume). Restaurer la base existante. Pour une première installation vierge seulement, initialiser le chemin avec `uv run python -m pipeline migrer`. Une base absente ou vide bloque la tâche planifiée.
2. Configurer les secrets `HEROKU_API_KEY` et `THREATMAP_HMAC_KEY`. Ajouter `RANSOMWARE_LIVE_API_KEY` uniquement pour les revendications autorisées.
3. Vérifier le paquet avec `bash scripts/release.sh --check`. Le workflow envoie seulement [project.toml](project.toml) et le contenu du build sous `dist/` à l’[API de build Heroku](https://devcenter.heroku.com/articles/build-and-release-using-the-api), puis attend son résultat. Le [buildpack statique](https://devcenter.heroku.com/articles/deploying-front-end-web) sert ce dossier.

## Vérifications

```sh
uv run ruff check .
uv run ruff format --check .
uv run mypy --strict .
uv run pytest --cov=pipeline --cov-fail-under=85 tests/
npm --prefix web run check
npm --prefix web test
npm run build
npm --prefix web run test:e2e
bash scripts/release.sh --check
```

Playwright utilise Chrome installé sur macOS ou Chromium installé avec `npm --prefix web exec -- playwright install chromium`. Les tests navigateur servent le site compilé sur la boucle locale.

## Contact et licence

Les demandes de rectification ou de retrait sont adressées au [mainteneur](mailto:thegrizzly.py@proton.me). Pour une vulnérabilité du logiciel, utiliser le [formulaire de sécurité privé GitHub](https://github.com/thegrizzlyjs/ThreatMap/security/advisories/new). Le code est distribué sous [AGPL-3.0](LICENSE).

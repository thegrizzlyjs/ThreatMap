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

La recherche DINUM utilise `/search` en mode minimal. Seules les personnes morales actives et diffusibles sont admissibles. La BAN via l’IGN fournit des points communaux de précision L2. Un département connu sans point contribue à la choroplèthe. Les deux services interviennent uniquement pour une organisation à rattacher.

`feed.json` ajoute `bulletins` et `stats.json` ajoute `bulletin_totals`. Le NIST NVD est consulté sans clé ou avec `NVD_API_KEY` sur sept jours, avec extraction du score CVSS du NIST lorsqu’il existe. EUVD est limité à la première page de 100 références. Les avis CERT-EU proviennent du RSS. Les deux manifestes MISP alimentent des totaux par date pour les seules fiches publiques, sans charger les événements. Le journal limite chaque source à 200 lignes. Un total absent indique une source indisponible. Voir [SOURCES.md](SOURCES.md) pour les licences et restrictions.

Sur Heroku, Ransomware.live alimente uniquement `national_claims`, un total national par mois de découverte UTC. Après exclusions par nom, domaine ou identifiant, les noms normalisés sont dédoublonnés en mémoire. La source ne fournit pas de rattachement SIREN pour ce calcul. Utiliser une exclusion par nom ou domaine pour un retrait. Aucune ligne individuelle ne passe en base, dans Astro ou dans les exports.

Seul le workflow public signé peut demander ce calcul. Il contrôle ses exécutions précédentes sur GitHub et diffère les lancements espacés de moins de 45 minutes. Le dyno limite à cinq minutes la validité de l’autorisation. Un seul appel PRO porte sur la France et le mois en cours, sans reprise. Les compilations, redémarrages et retraits n’interrogent jamais le fournisseur. Le total est alors indisponible jusqu’au prochain passage autorisé. La lecture du registre et les sept autres flux restent indépendants. Pour suspendre cette source, ajouter `ransomware.live` à `CYBERCARTE_DISABLED_SOURCES` et vérifier la publication sans compteur.

Chaque revendication porte la mention `claimed by` et un statut. Un recoupement entre un avis CERT-FR et une CVE du KEV ne confirme aucune attaque contre une organisation. Le journal inclut toutes les revendications exportées et les 200 dernières publications de chaque catégorie institutionnelle. Les compteurs institutionnels couvrent le catalogue local complet.

## Stockage et publication

- `CYBERCARTE_DB_PATH` désigne la base SQLite WAL privée. En local, conserver cette base et son journal d’audit. Sur Heroku, la base est temporaire et le registre privé fait autorité. Conserver également la même clé secrète `THREATMAP_HMAC_KEY` pour retrouver les exclusions. La perte ou le remplacement de la clé nécessite une restauration avant reprise.
- `CYBERCARTE_DISABLED_SOURCES` permet de suspendre des collectes par noms séparés par des virgules. Les autres paramètres réseau figurent dans [.env.example](.env.example). Les réponses HTTP ne sont pas archivées. Le cache persistant des flux publics conserve leurs validateurs HTTP.
- `CYBERCARTE_EXPORT_DIR` vaut `web/data` par défaut. Les quatre fichiers `incidents.geojson`, `feed.json`, `stats.json` et `departements.geojson` sont validés puis remplacés atomiquement fichier par fichier. Un horodatage commun permet de refuser un lot mélangé. Les limites administratives proviennent du référentiel versionné dans `web/geo`.
- [sync_data.mjs](web/scripts/sync_data.mjs) valide les schémas, sources, identifiants, volumes et contours avant de remplacer `web/public/data`. Astro valide ensuite les collections avec Zod. Une absence de revendications produit une carte sans marqueurs et aucune fiche. Les tests hors ligne disposent seuls de réponses HTTP simulées.

## Déploiement sur Heroku-26 et registre des retraits

L’application `threatmap` utilise les buildpacks classiques `heroku/python` puis `heroku/nodejs`. Le [script de compilation](scripts/heroku-build.sh) télécharge uniquement la branche principale du registre privé par SSH avec une clé de déploiement en lecture seule. La variable Heroku `THREATMAP_REGISTRY_KEY` contient cette clé en base64. Les fichiers privés restent dans un dossier temporaire hors de l’application. Le [Procfile](Procfile) démarre le serveur statique et les deux déclencheurs signés.

Avant la collecte, le pipeline vérifie le [schéma du registre](schemas/registre.schema.json), l’unicité des entrées et le HMAC du document complet, y compris si la liste est vide. Il importe les règles dans une nouvelle base SQLite, applique les exclusions avant stockage et à l’export puis vérifie la cohérence du site généré. L’absence de clé, une erreur de lecture ou un changement de révision pendant la compilation bloque le déploiement. La CI publique teste séparément les flux institutionnels sans accès au registre. Le déploiement Heroku refuse les exports individuels. Une éventuelle publication de fiches Ransomware.live nécessiterait une revue distincte et une modification du code.

La validation humaine d’un retrait précède son ajout dans le registre privé. Depuis ce dépôt, utiliser la commande privée documentée dans son README. Ne jamais saisir la cible dans un argument de commande ou dans Git. Choisir un identifiant présent dans les données. Un SIREN seul ne couvre pas une revendication sans rattachement. Si nécessaire, compléter par le domaine, la dénomination ou l’identifiant d’incident. Git conserve l’historique des empreintes et des révocations.

Le [workflow public](.github/workflows/actualiser.yml) signe une demande d’actualisation toutes les six heures à la minute 17 UTC et accepte un lancement manuel depuis `main`. Il vérifie ensuite les données publiées. Un webhook GitHub distinct signale à Heroku les changements de `exclusions.json` sur la branche principale du dépôt privé. Ces déclencheurs demandent uniquement la reconstruction du commit déjà déployé. L’intégration GitHub de Heroku reste responsable des nouvelles versions du code.

Le serveur vérifie la signature HMAC du corps brut, la fraîcheur des événements et leur origine. `THREATMAP_WEBHOOK_SECRET` sert au webhook privé, `THREATMAP_REFRESH_SECRET` au workflow public. Aucun jeton API Heroku n’est nécessaire. Une réponse HTTP 202 indique la mise en file. Surveiller la ligne `Published` dans les journaux du dyno et la date de `/data/stats.json` pour confirmer la publication.

Cette architecture suppose **un seul dyno web**. Le disque est temporaire. À chaque démarrage, le dyno vérifie le registre et reconstruit les données. Une seule compilation s’exécute à la fois. Une demande survenue en cours de compilation impose une nouvelle passe avant publication. Le serveur bascule sur le répertoire validé et les en-têtes associés en une seule opération. Le client Git de l’image de compilation Heroku-26 est inclus dans le paquet pour la lecture SSH à l’exécution.

En cas d’échec d’une actualisation périodique, la dernière version validée reste accessible. Au démarrage et après notification de retrait, si le site contient des revendications, les pages et exports sont suspendus (HTTP 503) jusqu’à la prochaine compilation réussie. Vérifier la disparition de la fiche après chaque retrait. Si le webhook n’a pas été livré, relancer le workflow public. En urgence, activer le mode maintenance de Heroku puis corriger le registre et redémarrer le dyno avant de rétablir l’accès.

Le paquet Fir de [scripts/release.sh](scripts/release.sh) reste disponible pour contrôle local. La production Cedar utilise le projet complet.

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

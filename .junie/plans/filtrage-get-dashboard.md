---
sessionId: session-261205-230955-d8dd
---

# Exigences

### Objectif
Ajouter au tableau de bord ThreatMap un filtrage multicritères via formulaire HTML natif `GET`, traité côté Python et compatible avec la politique zéro JavaScript.

### Portée et comportement
- Critères combinables : période (24 h, 7 j, 30 j ou tout), département, secteur, groupe/famille revendiqué, statut de vérification et tension départementale Bloc 3.
- Appliquer un `AND` entre les catégories de critères et un `OR` entre les valeurs sélectionnées dans une même catégorie.
- Conserver les valeurs sélectionnées dans le formulaire et offrir une réinitialisation vers `/`.
- Mettre à jour ensemble les incidents de la carte, le flux d’incidents et les KPI calculés à partir des incidents. Les événements CERT-FR/KEV et les synthèses Bloc 3 restent identifiés comme données de contexte, et ne sont pas présentés comme des incidents filtrés.
- Exclure les valeurs de requête invalides selon des valeurs autorisées dérivées des exports validés ; n’ajouter ni authentification, ni cookies, ni JavaScript.

### Critères d’acceptation
- Les champs de filtre sont sémantiques, nommés, accessibles et conservent leur état après soumission.
- Le filtrage est effectué sur les données validées en mémoire et respecte les combinaisons choisies.
- Cible de performance : filtre sous 30 ms et réponse complète sous 40 ms pour 2 000 incidents, à vérifier avec un jeu synthétique déterministe.

# Conception technique

### Implémentation actuelle
- `pipeline/rendu_web.py:ecrire_site()` valide `incidents.geojson`, `stats.json` et `feed.json`, calcule le tableau de bord, génère la carte SVG puis écrit une seule page statique. Le dépôt ne contient pas de serveur HTTP ni de dépendance FastAPI.
- `pipeline/data_engine.py:construire_tableau_bord()` calcule les KPI et compose une chronologie d’incidents, d’avis, de KEV et d’alertes. Certains KPI utilisent les statistiques globales ; le flux peut également fournir des incidents séparés de la collection GeoJSON.
- `web/templates/accueil.html.j2` intègre actuellement les cases de statut sans formulaire ni noms de champs. `web/css/style.css` les applique uniquement à l’affichage via `:has()`.
- `pipeline/modeles_export.py:ProprietesIncident` fournit `department`, `sector`, `naf_section`, `claimed_by`, `threat_type`, `status` et `first_claim_date`. Il n’existe pas de sévérité individuelle par incident ; la tension Bloc 3 est définie par département dans `Statistiques.departments_summary`.

### Décisions
- Ajouter un serveur FastAPI, conformément à votre choix, et garder le générateur statique existant pour préserver le flux d’export actuel.
- Maintenir deux critères distincts : `status` pour `claimed/corroborated/confirmed/denied` et `sev` pour la tension Bloc 3 `normal/warning/critical` du département. La tension ne sera jamais décrite comme une gravité individuelle.
- Traiter le groupe revendiqué (`claimed_by`) comme dimension famille/groupe disponible dans l’export ; utiliser une normalisation documentée des champs `sector` et `naf_section` pour les catégories proposées.
- Recharger et valider les fichiers d’export à l’initialisation de l’application, puis appliquer les filtres en mémoire par requête. Le HTML restera rendu côté serveur avec Jinja2 et autoéchappement.

### Flux des composants
```mermaid
graph LR
B[Navigateur GET] --> A[FastAPI]
A --> F[pipeline.filter_engine]
F --> D[pipeline.data_engine]
D --> M[Carte SVG]
D --> T[Jinja accueil]
M --> T
T --> B
```

### Contrats et fichiers
- Ajouter `pipeline/filter_engine.py` avec un modèle immuable de filtres validés et une fonction de filtrage des incidents. Elle valide les périodes et valeurs permises, combine les catégories par `AND` et les choix d’une catégorie par `OR`, et prépare les options du formulaire.
- Ajouter `app.py` avec la route `GET /`, typant les paramètres, appliquant le filtre puis rendant la page. Servir les feuilles de style et les pages d’information/fiches incident existantes par chemins explicites, sans exposer directement les fichiers de données brutes.
- Dans `pipeline/rendu_web.py`, extraire ou réutiliser la construction du contexte commun afin que l’export statique et le endpoint dynamique partagent les mêmes calculs et la même génération SVG.
- Dans `pipeline/data_engine.py`, calculer les KPI incident-dépendants à partir de la sélection filtrée ; limiter la chronologie d’incidents de la même façon, tout en conservant les événements CERT-FR/KEV avec leur contexte d’origine.
- Ajouter `web/templates/components/filters_form.html.j2`, l’inclure dans `web/templates/accueil.html.j2`, et ajuster `web/css/style.css` pour les contrôles natifs. Les résultats sélectionnés sont réinjectés par Jinja ; les couleurs Bloc 3 restent la synthèse publiée de référence.
- Ajouter FastAPI et Uvicorn aux dépendances d’exécution dans `pyproject.toml` et mettre à jour `uv.lock`.

# Validation

### Scénarios de test
- Tests unitaires de `pipeline/filter_engine.py` : période, département, normalisation des secteurs, groupe revendiqué, statut, tension départementale, règles `AND`/`OR`, valeurs inconnues et filtres vides.
- Tests du rendu et des KPI : vérifier que les mêmes incidents sélectionnés apparaissent dans le flux et les marqueurs SVG, que les métriques incident-dépendantes sont recalculées, et que les événements CERT-FR/KEV gardent leur provenance distincte.
- Test d’intégration FastAPI avec fixtures locales : soumettre plusieurs paramètres GET, vérifier le HTML rendu et la conservation des valeurs sélectionnées, puis vérifier la réinitialisation et le service des ressources nécessaires.
- Mesurer le chemin complet sur un jeu synthétique de 2 000 incidents ; vérifier les cibles de 30 ms pour le filtre et de 40 ms pour le rendu complet sans introduire d’appels réseau dans les tests.
- Exécuter Ruff, mypy strict, la suite Pytest et `git diff --check`.

# Delivery Steps

### ✓ Step 1: Créer le moteur de filtres validés
Le pipeline expose une sélection immuable de critères validés et filtre les incidents en mémoire selon les règles combinatoires convenues.
- Ajouter `pipeline/filter_engine.py` avec les choix de période, les valeurs départementales et les options secteurs/groupes dérivées des exports.
- Implémenter les critères distincts de statut de vérification (`status`) et de tension départementale Bloc 3 (`sev`), sans assimiler tension et gravité d’incident.
- Appliquer `AND` entre catégories et `OR` dans les valeurs multi-sélectionnées ; ignorer ou normaliser explicitement les paramètres inconnus.
- Ajouter les tests unitaires des critères individuels, des combinaisons et des valeurs invalides.

### ✓ Step 2: Rendre le tableau de bord sensible aux filtres
Les incidents filtrés alimentent de manière cohérente les KPI incident-dépendants, les marqueurs SVG et les cartes d’incident de la chronologie.
- Adapter `pipeline/data_engine.py` pour recalculer les indicateurs incident-dépendants à partir de la sélection, plutôt que des seuls agrégats globaux incompatibles avec les filtres.
- Ajuster `pipeline/rendu_web.py` pour partager la préparation du contexte entre l’export statique et le rendu dynamique, sans casser `ecrire_site()`.
- Créer `web/templates/components/filters_form.html.j2` et l’inclure dans `web/templates/accueil.html.j2` avec formulaire `GET`, choix accessibles et valeurs sélectionnées réaffichées.
- Mettre à jour `web/css/style.css` pour le formulaire natif et retirer les sélecteurs CSS devenus obsolètes ; préserver les couleurs Bloc 3 de référence et distinguer les événements CERT-FR/KEV des incidents filtrés.
- Couvrir le rendu des marqueurs, KPI, événements et état des champs par des tests locaux.

### ✓ Step 3: Ajouter la route FastAPI et valider le flux complet
La page d’accueil est servie par FastAPI avec des filtres GET, tandis que l’export statique et les autres pages du site restent disponibles.
- Ajouter `app.py` avec le chargement validé en mémoire, la route `GET /`, l’application des filtres et le rendu Jinja2.
- Servir explicitement les CSS, pages éditoriales et fiches incident nécessaires, sans exposer les exports bruts comme fichiers statiques.
- Ajouter FastAPI et Uvicorn dans `pyproject.toml`, mettre à jour `uv.lock` et documenter le lancement et la coexistence avec l’export statique dans `README.md`.
- Ajouter des tests d’intégration FastAPI sans réseau pour les paramètres combinés, la persistance de l’état du formulaire, la réinitialisation et les ressources servies.
- Mesurer le traitement sur 2 000 incidents et vérifier les contrôles Ruff, mypy strict, Pytest et `git diff --check`.

### ✓ Step 4: Ajouter le partage sans compte et la vue imprimable
Une URL canonique restitue la même sélection sans cookie ni stockage client, et le tableau de bord peut être imprimé en rapport A4 sans JavaScript.
- Construire un lien de partage canonique depuis les filtres validés et les paramètres de navigation pris en charge, puis l’afficher dans un champ texte `readonly`.
- Ajouter une navigation vers la zone de rapport et une feuille `@media print` qui produit une mise en page A4 lisible, sans prétendre déclencher l’impression automatiquement.
- Vérifier par tests que l’URL partagée restitue les filtres et les KPI correspondants, qu’aucune réponse ne définit de cookie et qu’aucun script client n’est introduit.
- Exécuter les vérifications ciblées, Ruff, mypy, les tests applicables et `git diff --check`.
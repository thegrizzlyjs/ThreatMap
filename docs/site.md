# Site web

Le site est **statique**, sans étape de build : HTML, CSS et JavaScript natif (modules ES)
dans `web/`. Les données viennent de `web/data/`, produit par `python -m pipeline exporter`.

- Thèmes clair et sombre : suivent `prefers-color-scheme` ; le bouton ◐ force un thème (mémorisé localement).
- Accessibilité : lien d'évitement, repères `header/nav/main/footer`, zone `aria-live`,
  focus visible, cibles d'au moins 44 px, `prefers-reduced-motion` respecté.
- Responsive : sidebar + carte côte à côte, empilées sous 800 px.
- Sécurité : CSP stricte (`default-src 'self'`), aucune ressource tierce chargée.

Aperçu local :

```bash
uv run python -m pipeline exporter   # ou des données de démonstration
python3 -m http.server -d web 8000
```

## Carte (T12)

- MapLibre GL JS 6.9.1 est copié dans `web/vendor/maplibre-gl/` (BSD-3-Clause, voir son README).
  Il n'y a **aucun fond de carte tiers ni clé d'API**.
- Contours des départements : `web/geo/departements.geojson`. Ils viennent des
  [contours administratifs Etalab 2025](https://www.data.gouv.fr/datasets/contours-administratifs)
  (simplification à 1 000 m, ODbL, © contributeurs OpenStreetMap). L'attribution est affichée
  sur la carte.
- Couches : départements colorés selon leur part relative au département le plus touché et densité
  (heatmap) pondérée par ce même maximum dans la sélection courante, clusters, points colorés par
  statut. Un sélecteur donne accès aux territoires d'outre-mer.
- Les fenêtres contextuelles sont construites avec `textContent` : le texte collecté n'est jamais
  interprété comme du HTML.
- Données fictives pour le développement : `uv run python -m pipeline exporter-demonstration --count 1000`.
  Elles sont signalées par un fichier `DEMO` et ne doivent jamais être publiées.
- Performance mesurée en local (Chrome sans GPU, rendu WebGL logiciel) : avec 1 000 incidents,
  données chargées et affichées en ~0,5 s.

## Flux, filtres et recherche (T13)

- La sidebar propose une recherche plein texte, insensible aux accents (organisation, groupe,
  commune, secteur), et des filtres par statut, groupe, département et période. Elle liste les
  100 incidents les plus récents.
- L'état des filtres est porté par l'URL (`?q=&statut=claimed,confirmed&groupe=&dep=69&periode=90`) :
  une vue filtrée se partage en copiant l'adresse.
- La carte et la coloration des départements se recalculent sur la sélection.
- Un clic dans la liste centre la carte sur l'incident, ou ouvre sa fiche s'il n'est pas localisé.

## Fiche incident (T14)

`incident.html?id=<id>` affiche :

- le libellé de revendication en évidence (« Revendiqué par X ») et un badge de statut ;
- un avertissement qui rappelle la règle et explique le statut ;
- la chronologie (première revendication, dernière source) ;
- le rattachement (SIREN lié à l'Annuaire des entreprises, commune avec la mention « centre de la
  commune », département, secteur déclaré et section NAF) ;
- la liste datée des sources ;
- un lien vers la procédure de droit de réponse.

Seules les URL http(s) deviennent des liens (`rel="noopener noreferrer nofollow"`). La page n'est
pas indexée (`noindex`).

## Pages de confiance (T15)

`about.html`, `methodologie.html`, `mentions-legales.html` et `droit-de-reponse.html`. Les mentions
légales et la procédure de droit de réponse sont des **brouillons**, signalés sur la page même.
Les champs « À COMPLÉTER » (éditeur, contact, licence) doivent être renseignés et le texte relu
juridiquement avant toute publication.

# Site web

Le site est **statique**, sans étape de build : HTML, CSS et JavaScript natif (modules ES)
dans `web/`. Les données viennent de `web/data/`, produit par `python -m pipeline export`.

- Thèmes clair et sombre : suivent `prefers-color-scheme` ; le bouton ◐ force un thème (mémorisé localement).
- Accessibilité : lien d'évitement, repères `header/nav/main/footer`, zone `aria-live`,
  focus visible, cibles d'au moins 44 px, `prefers-reduced-motion` respecté.
- Responsive : sidebar + carte côte à côte, empilées sous 800 px.
- Sécurité : CSP stricte (`default-src 'self'`), aucune ressource tierce chargée.

Aperçu local :

```bash
uv run python -m pipeline export   # ou des données de démonstration
python3 -m http.server -d web 8000
```

## Carte (T12)

- MapLibre GL JS 6.9.1 est copié dans `web/vendor/maplibre-gl/` (BSD-3-Clause, voir son README).
  Il n'y a **aucun fond de carte tiers ni clé d'API**.
- Contours des départements : `web/geo/departements.geojson`. Ils viennent des
  [contours administratifs Etalab 2025](https://www.data.gouv.fr/datasets/contours-administratifs)
  (simplification à 1 000 m, ODbL, © contributeurs OpenStreetMap). L'attribution est affichée
  sur la carte.
- Couches : départements colorés selon leur part relative au département le plus touché (carte
  normalisée), clusters, points colorés par statut, et une densité (heatmap) en option. Un
  sélecteur donne accès aux territoires d'outre-mer.
- Les fenêtres contextuelles sont construites avec `textContent` : le texte collecté n'est jamais
  interprété comme du HTML.
- Données fictives pour le développement : `uv run python -m pipeline demo-export --count 1000`.
  Elles sont signalées par un fichier `DEMO` et ne doivent jamais être publiées.
- Performance mesurée en local (Chrome sans GPU, rendu WebGL logiciel) : avec 1 000 incidents,
  données chargées et affichées en ~0,5 s.

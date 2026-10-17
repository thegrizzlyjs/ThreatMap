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

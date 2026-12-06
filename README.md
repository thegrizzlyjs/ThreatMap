# ThreatMap

ThreatMap est un projet open source de veille cartographique sur les cybermenaces. Il collecte des métadonnées publiques, les normalise dans un pipeline Python et produit un site statique à partir des données disponibles.

## Avertissement

Une revendication n'est jamais présentée comme un fait. Chaque entrée affiche `claimed by <group>` avec un statut explicite (`claimed`, `corroborated`, `confirmed`, `denied`).

## Installation

Pré-requis : Python 3.11+ et [uv](https://docs.astral.sh/uv/).

```bash
uv sync --all-groups
```

## Développement

```bash
uv run ruff check .
uv run mypy .
uv run pytest
```

## Génération du site

`uv run python -m pipeline exporter` écrit les exports et génère le site HTML statique.
Les fiches d'incident sont produites dans `web/incidents/`. La carte SVG et ses contours GeoJSON
sont générés localement en Python ; aucun fond de carte, bibliothèque cartographique cliente ou
code JavaScript n'est requis. Elle inclut les territoires ultramarins dans des encarts et colore
les départements selon les indices de tension du Bloc 3 lorsque `stats.json` est valide.

Les données de démonstration sont identifiées par `web/data/DEMO` et ne doivent pas être publiées.

## Tableau de bord filtrable

Le générateur statique reste disponible avec `uv run python -m pipeline exporter`. Pour servir le
tableau de bord avec le formulaire GET et le recalcul des indicateurs, démarrer séparément
l'application FastAPI après avoir placé des exports valides dans `web/data` :

```bash
uv run uvicorn app:app --host 127.0.0.1 --port 8000
```

Au démarrage, l'application valide et charge les exports en mémoire ; elle refuse de démarrer si
`incidents.geojson` est absent ou invalide. Les fichiers de données bruts ne sont pas exposés par
le serveur. Les deux modes partagent les mêmes gabarits et le même rendu SVG, mais la génération
statique et le serveur HTTP restent indépendants.

Pour prévisualiser un jeu fictif :

```bash
uv run python -m pipeline exporter-demonstration --count 100
python3 -m http.server -d web 8000
```

Le NVD est répertorié dans `SOURCES.md` comme `to verify` ; aucun collecteur ne l'interroge tant
que ses conditions d'utilisation et ses limites de débit n'ont pas été validées.

## Contribution

- Ne jamais stocker de données volées ni de données personnelles.
- Utiliser uniquement des métadonnées publiques.
- Traiter tout contenu collecté comme non fiable.
- N'activer un collecteur que si sa source est marquée `validated` dans `SOURCES.md`.

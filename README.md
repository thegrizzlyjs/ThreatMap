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

`uv run python -m pipeline exporter` écrit les exports et génère le site HTML/Folium statique.
Les fiches d'incident sont produites dans `web/incidents/`. La carte et ses bibliothèques Leaflet
sont locales ; aucun fond de carte ni service tiers n'est requis. Folium génère le JavaScript de
rendu, sans scripts applicatifs écrits à la main.

Les données de démonstration sont identifiées par `web/data/DEMO` et ne doivent pas être publiées.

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

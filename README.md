# CyberCarte FR

CyberCarte FR est un projet open source visant à cartographier en quasi temps réel les cybermenaces affectant la France, en reliant les revendications d'acteurs (sites de fuite, Telegram) aux déclarations d'organisations (communiqués, autorités, médias).

## Avertissement

**Une entrée `claimed` n'est pas une confirmation.**
Chaque incident doit conserver un statut de vérification explicite (`claimed`, `corroborated`, `confirmed`, `denied`) et ne jamais présenter une revendication comme un fait.

## Installation

Pré-requis : Python 3.12+ et [uv](https://docs.astral.sh/uv/).

```bash
uv sync --all-groups
```

## Développement

```bash
uv run ruff check .
uv run mypy .
uv run pytest
```

## Contribution

- Ne jamais stocker de données volées ni de données personnelles.
- Utiliser uniquement des métadonnées publiques.
- Traiter tout contenu collecté comme non fiable.
- N'activer un collecteur que si sa source est marquée `validated` dans `SOURCES.md`.

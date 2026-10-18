# Modèle de données

Base SQLite locale (`CYBERCARTE_DB_PATH`, par défaut `data/cybercarte.sqlite3`), créée avec :

```bash
uv run python -m pipeline migrer
```

## Tables

| Table | Rôle |
|---|---|
| `organizations` | Personnes morales rattachées (nom, SIREN, domaine, secteur NAF, commune, département, coordonnées **de la commune**, méthode et niveau de confiance du rattachement). |
| `raw_items` | Éléments bruts collectés par source (`source`, `external_id` unique) avec empreinte SHA-256. Conservés localement, jamais exportés tels quels. |
| `incidents` | Un incident : victime, type de menace, groupe revendicateur, date de première revendication, statut (`claimed`, `corroborated`, `confirmed`, `denied`). |
| `incident_sources` | Sources d'un incident (plusieurs par incident, une URL unique par incident). |
| `verification_events` | Historique des changements de statut, avec motif et source. |
| `schema_migrations` | Versions appliquées. |

## Règles

- Tout le SQL est dans `pipeline/stockage/` ; un test échoue si du SQL apparaît ailleurs.
- Migrations versionnées : `pipeline/stockage/migrations/NNNN_description.sql`, jamais modifiées une fois fusionnées.
- **Aucune donnée personnelle** : pas de dirigeants, de personnes physiques, d'adresses précises, d'e-mails ni de téléphones. Pas de contenu des fuites : ni fichiers, ni échantillons, ni liens `.onion`.
- SQL standard (pas de fonctions propres à SQLite dans le dépôt), pour faciliter un passage à PostgreSQL.

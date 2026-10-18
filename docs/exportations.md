# Exports statiques

`uv run python -m pipeline exporter` écrit dans `CYBERCARTE_EXPORT_DIR` (par défaut `web/data/`,
non versionné) trois fichiers, validés juste après leur écriture :

| Fichier | Contenu | Schéma |
|---|---|---|
| `incidents.geojson` | Un `Feature` par incident. `geometry` vaut `null` si l'incident n'est pas localisé. Coordonnées au niveau de la commune uniquement. | `schemas/incidents.schema.json` |
| `feed.json` | Les 200 derniers incidents, vulnérabilités KEV et publications CERT-FR. | `schemas/feed.schema.json` |
| `stats.json` | Totaux par statut, département, mois, groupe et section NAF, plus la fraîcheur des sources. | `schemas/stats.schema.json` |

Chaque incident porte `claim_label` (« Revendiqué par X »), `status` et `status_label`,
ainsi que l'avertissement `disclaimer` et les attributions requises par les sources.

Les modèles Pydantic de `pipeline/modeles_export.py` refusent tout champ inconnu
(`extra="forbid"`). Un export invalide fait donc échouer la commande et les tests. Les schémas
JSON sont régénérés par `uv run python -m pipeline exporter --schemas`. Un test échoue s'ils ne
correspondent plus aux modèles.

`uv run python -m pipeline valider-exportations` revalide des exports existants, par exemple avant
leur publication.

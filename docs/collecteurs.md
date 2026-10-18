# Cadre commun des collecteurs

Un collecteur hérite de `pipeline.collecteurs.base.Collecteur` :

```python
class MonCollecteur(Collecteur):
    nom_source = "Nom exact dans SOURCES.md"

    def collecter(self, client_http: ClientHttp) -> Iterable[ElementCollecte]:
        donnees = client_http.recuperer("https://exemple.org/api").json()
        for entree in donnees:
            yield ElementCollecte(external_id=entree["id"], payload={...champs publics utiles...})
```

`pipeline.collecteurs.lanceur.executer_collecteur` se charge du reste :

- **Contrôle d'activation** : la source doit être `validated` dans `SOURCES.md` et absente de
  `CYBERCARTE_DISABLED_SOURCES` ; `verifier_configuration()` peut aussi refuser (par exemple une clé
  absente). Sinon l'exécution est journalisée `skipped` et aucune requête n'est envoyée.
- **Politesse** : `ClientHttp` attend `CYBERCARTE_REQUEST_DELAY` secondes entre deux requêtes, envoie un
  User-Agent identifiable, et reprend au plus `CYBERCARTE_MAX_RETRIES` fois sur erreur réseau,
  429 ou 5xx (en respectant `Retry-After`, plafonné à 5 min).
- **Brut et empreinte** : chaque réponse est archivée dans `CYBERCARTE_RAW_DIR/<source>/<date>/<sha256>.raw`
  (ignoré par Git, jamais publié). Chaque élément est stocké dans `raw_items` avec l'empreinte
  SHA-256 de son contenu ; un identifiant déjà connu n'est jamais dupliqué.
- **Reprise après erreur** : Une exception est capturée et journalisée dans `collector_runs`
  (`failed`, motif). Les éléments déjà reçus restent enregistrés ; l'exécution suivante reprend.
  Une source en échec ne bloque pas les autres.

Le contenu collecté est **non fiable** : il est stocké comme donnée et n'est jamais interprété
comme une instruction ni rendu en HTML sans échappement.

Tests : toujours avec `httpx.MockTransport` ou des fichiers de `tests/fixtures/`, jamais le réseau.

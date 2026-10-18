# Rattachement aux organisations et géolocalisation

Module `pipeline/enrichissement/`.

1. **Recherche** (`companies.py`) : API publique Recherche d'entreprises
   (`https://recherche-entreprises.api.gouv.fr/search`, 5 requêtes/s maximum pour une limite
   documentée de 7). On cherche le nom normalisé de la victime, puis le libellé du domaine.
   Sont **exclus** : les entrepreneurs individuels (nature juridique `1xxx`, ce sont des personnes
   physiques), les unités fermées et les unités non diffusibles. Les dirigeants et les adresses
   ne sont jamais lus.
2. **Correspondance** (`resolver.py`), avec un niveau de confiance par méthode :

   | Méthode | Règle | Confiance |
   |---|---|---|
   | `nom_exact` | nom normalisé de la victime = raison sociale normalisée | 0,9 |
   | `domaine_nom` | libellé du domaine (≥ 4 caractères) = raison sociale sans espaces | 0,8 |
   | `sigle_exact` | nom de la victime = sigle (≥ 3 caractères) | 0,7 |

   Seuil par défaut : **0,8**. Sous le seuil, ou si plusieurs SIREN obtiennent le meilleur score,
   on ne rattache pas : l'incident reste **non localisé**.
3. **Localisation** (`geocoding.py`) : centroïde de la **commune du siège** via la Géoplateforme
   (`https://data.geopf.fr/geocodage/search?type=municipality&citycode=…`), arrondi à 4 décimales.
   Jamais l'adresse. Le département provient de Sirene.
4. **Cache** : table `lookup_cache` (30 jours pour les entreprises, sans expiration pour les communes).

Limites : le siège n'est pas forcément le site touché ; les homonymes sont écartés plutôt que
devinés. Les seuils sont à valider par le mainteneur à partir du jeu de test annoté (phase 2).

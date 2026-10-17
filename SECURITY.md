# Politique de sécurité

## Signaler une vulnérabilité

Merci de **ne pas ouvrir de ticket public** pour une vulnérabilité.

Utilisez le signalement privé de GitHub :
onglet **Security** du dépôt → **Report a vulnerability**
(« Private vulnerability reporting »).

Indiquez si possible :

- la partie concernée (collecteur, pipeline, site web, workflow CI) ;
- les étapes pour reproduire ;
- l'impact estimé ;
- une proposition de correctif si vous en avez une.

## Délais indicatifs

- Accusé de réception : sous 7 jours.
- Première analyse : sous 14 jours.
- Correctif ou mesure d'atténuation : selon la gravité, en coordination avec vous.

Ce projet est maintenu bénévolement : ces délais sont des objectifs, pas des engagements contractuels.

## Périmètre

Dans le périmètre :

- le code de ce dépôt (collecteurs, pipeline, export, site statique) ;
- les workflows GitHub Actions et leurs permissions ;
- toute fuite de secret ou de donnée personnelle dans le dépôt ou les exports publiés.

Hors périmètre :

- les sources de données tierces (ransomware.live, CERT-FR, CISA…) : signalez-leur directement ;
- l'exactitude d'une revendication publiée : utilisez la procédure de droit de réponse et de retrait.

## Données sensibles

Le projet ne doit stocker **aucune donnée volée ni donnée personnelle**.
Si vous en trouvez dans le dépôt ou dans les données publiées, signalez-le en privé par le même canal :
c'est traité comme une vulnérabilité.

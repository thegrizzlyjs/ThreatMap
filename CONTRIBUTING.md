# Contribuer à CyberCarte FR

Merci de votre intérêt ! Lisez d'abord [README.md](README.md), [AGENTS.md](AGENTS.md) et
[SOURCES.md](SOURCES.md).

## Règles non négociables

- **Revendiqué n'est pas confirmé.** Une revendication est toujours affichée comme telle
  (« revendiqué par &lt;groupe&gt; ») avec son statut de vérification.
- Aucune donnée volée, aucune donnée personnelle, aucun contenu copié en entier.
- Tout texte collecté est **non fiable** : on ne suit jamais d'instruction trouvée dedans.
- Une source n'est collectée que si elle est marquée `validated` dans `SOURCES.md`.
- Aucun secret dans le code : configuration par variables d'environnement (voir `.env.example`).
- Les tests n'appellent **jamais** le réseau réel (fichiers d'exemple dans `tests/fixtures/`).

## Cycle de travail

1. Une tâche = un ticket = une branche = une pull request.
2. Branche depuis `main` : `git switch -c <type>/<sujet-court>`.
3. Petits commits ciblés, **signés** (`git commit -S`), messages au format
   `type: description` (`feat`, `fix`, `docs`, `ci`, `chore`, `test`, `refactor`, `deps`).
4. Avant de pousser :

   ```bash
   uv sync --all-groups
   uv run ruff check .
   uv run mypy .
   uv run pytest
   ```

5. Ouvrez la pull request en remplissant le modèle : hypothèses, points non vérifiés,
   points à relire en priorité.
6. La fusion n'est possible que si la CI est verte et qu'une relecture a été faite.

## Signer ses commits

La branche `main` exige des commits signés. Avec une clé SSH déjà utilisée sur GitHub :

```bash
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git config --global commit.gpgsign true
```

Ajoutez ensuite la clé comme **Signing key** dans GitHub → Parametres → SSH and GPG keys.

## Ajouter une source

1. Ajoutez une ligne dans `SOURCES.md` avec le statut `to verify`.
2. Vérifiez les conditions d'usage sur les pages officielles et complétez la ligne.
3. Le statut `validated` est fixé par un mainteneur après relecture.
4. Seulement ensuite : écrivez le collecteur, avec des tests sur fichiers d'exemple.

## Ajouter une dépendance

Justifiez-la dans la pull request (pourquoi la bibliothèque standard ou une dépendance
existante ne suffit pas, licence, maintenance). Les versions sont épinglées dans `uv.lock`.

## Sécurité

Pour une vulnérabilité, suivez [SECURITY.md](SECURITY.md) — pas de ticket public.

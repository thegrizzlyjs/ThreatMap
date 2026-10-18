# Réglages GitHub à appliquer (T01)

Ces réglages ne peuvent pas être versionnés dans le dépôt : ils sont à appliquer **à la main**
par un administrateur. Cochez chaque ligne une fois faite.

> **Prérequis selon la visibilité du dépôt.** Le dépôt est actuellement **privé**. Sur un compte
> GitHub Free, les règles de protection de branche, CodeQL (code scanning), le secret scanning
> natif et GitHub Pages ne sont disponibles **que pour les dépôts publics** (ou avec GitHub Pro /
> Advanced Security). Le workflow `Secrets` (gitleaks) fonctionne dans tous les cas.
> À VÉRIFIER par vous selon votre offre : https://docs.github.com/fr/get-started/learning-about-github/githubs-plans

## 1. Règle de protection de `main`

Parametres → Rules → Rulesets → **New branch ruleset**

- [ ] Nom : `protect-main` ; Enforcement status : **Active**
- [ ] Target branches : **Include default branch**
- [ ] Bypass list : vide (ou vous seul, en mode « pull request only »)
- [ ] **Restrict deletions**
- [ ] **Block force pushes**
- [ ] **Require signed commits**
- [ ] **Require a pull request before merging**
  - [ ] Required approvals : 0 si vous êtes seul mainteneur (1 dès qu'il y a un second mainteneur)
  - [ ] **Dismiss stale pull request approvals when new commits are pushed**
  - [ ] **Require conversation resolution before merging**
  - [ ] Allowed merge methods : **Squash** (et Merge si souhaité). Désactiver **Rebase** :
        il est incompatible avec « Require signed commits ».
- [ ] **Require status checks to pass**
  - [ ] **Require branches to be up to date before merging**
  - [ ] Checks requis (ils apparaissent après une première exécution) :
    - `quality` (workflow CI)
    - `gitleaks` (workflow Secrets)
    - `Analyse (python)` et `Analyse (actions)` (workflow CodeQL, une fois disponible)
- [ ] **Require code scanning results** (CodeQL, seuil : *High or higher*) — si disponible

Critère d'acceptation T01 à tester : ouvrir une PR avec un commit non signé, ou avec un test
volontairement cassé, et vérifier que le bouton de fusion est bloqué.

## 2. Fusion et branches

Parametres → General → Pull Requests

- [ ] Autoriser **Squash merging** ; désactiver **Rebase merging**
- [ ] **Always suggest updating pull request branches**
- [ ] **Automatically delete head branches**

## 3. Actions

Parametres → Actions → General

- [ ] Actions permissions : **Allow thegrizzlyjs, and select non-thegrizzlyjs, actions and reusable workflows**
  - [ ] Allow actions created by GitHub
  - [ ] Autoriser explicitement : `astral-sh/setup-uv@*`
- [ ] **Require actions to be pinned to a full-length commit SHA** (si proposé)
- [ ] Workflow permissions : **Read repository contents and packages permissions** (lecture seule par défaut)
- [ ] Décocher **Allow GitHub Actions to create and approve pull requests**
- [ ] Fork pull request workflows : **Require approval for all external contributors**

## 4. Sécurité

Parametres → Advanced Security (ou « Code security »)

- [ ] **Private vulnerability reporting** : Enable (utilisé par `SECURITY.md`)
- [ ] **Dependency graph** : Enable
- [ ] **Dependabot alerts** : Enable
- [ ] **Dependabot security updates** : Enable
- [ ] Dependabot version updates : déjà configuré par `.github/dependabot.yml`
- [ ] **Secret Protection / Secret scanning** : Enable
  - [ ] **Push protection** : Enable
- [ ] **Code scanning** : utiliser le workflow avancé `.github/workflows/codeql.yml`
      (ne pas activer aussi la « default setup », les deux entrent en conflit)

## 5. Compte

- [ ] Authentification à deux facteurs activée sur votre compte GitHub
- [ ] Votre clé SSH de signature déclarée comme **Signing key**
- [ ] **Vigilant mode** activé (Parametres → SSH and GPG keys) : les commits non signés
      sont marqués « Unverified »

## Vérification finale

- [ ] Une PR de test avec un commit non signé ne peut pas être fusionnée
- [ ] Une PR de test avec `assert False` dans un test ne peut pas être fusionnée
- [ ] Un faux secret de test (par ex. une clé AWS d'exemple) fait échouer `gitleaks`

"""Lecture du registre ``SOURCES.md`` : une source ne s'exécute que si elle est ``validated``."""

# Classe Path pour la manipulation de chemins de fichiers
from pathlib import Path


def charger_statuts_sources(chemin: Path) -> dict[str, str]:
    """Renvoie ``{nom de la source en minuscules: statut}`` depuis le tableau principal.

    Args:
        chemin: Chemin du fichier Markdown décrivant le registre des sources.

    Returns:
        Dictionnaire associant chaque nom de source normalisé à son statut.
    """
    # Dictionnaire associant chaque nom de source à son statut
    statuts: dict[str, str] = {}
    # Liste des noms de colonnes de l'en-tête du tableau Markdown
    en_tete: list[str] | None = None
    # Parcourt chaque ligne du fichier SOURCES.md
    for ligne in chemin.read_text(encoding="utf-8").splitlines():
        # Supprime les espaces superflus en début et fin de ligne
        ligne_nettoyee: str = ligne.strip()
        # Ignore les lignes qui ne sont pas des lignes de tableau Markdown
        if not ligne_nettoyee.startswith("|"):
            # Arrête la lecture si le tableau principal est déjà terminé
            if en_tete is not None and statuts:
                break
            continue
        # Découpe la ligne en cellules et nettoie chaque valeur
        cellules: list[str] = [cellule.strip() for cellule in ligne_nettoyee.strip("|").split("|")]
        # Identifie l'en-tête du tableau
        if en_tete is None:
            # Normalise les noms des colonnes
            en_tete_minuscule: list[str] = [_cle_colonne(cellule) for cellule in cellules]
            # Vérifie si les colonnes nécessaires 'name' et 'status' sont présentes
            if "name" in en_tete_minuscule and "status" in en_tete_minuscule:
                en_tete = en_tete_minuscule
            continue
        # Ignore la ligne de séparation du tableau (|---|---|)
        if set("".join(cellules)) <= set("-: "):
            continue
        # Associe les cellules aux en-têtes
        ligne_dict: dict[str, str] = dict(zip(en_tete, cellules, strict=False))
        # Enregistre le nom normalisé et le statut
        statuts[ligne_dict["name"].lower()] = ligne_dict["status"].lower()
    # Retourne le dictionnaire complet des statuts
    return statuts


def est_source_active(
    nom: str, statuts: dict[str, str], desactivees: frozenset[str] = frozenset()
) -> tuple[bool, str]:
    """Indique si une source est activée et retourne la raison associée.

    Args:
        nom: Nom officiel de la source à vérifier.
        statuts: Table ``{nom_source: statut}`` issue de ``SOURCES.md``.
        desactivees: Ensemble des noms de sources désactivées par configuration.

    Returns:
        Tuple ``(est_active, motif)`` précisant l'autorisation et sa raison.
    """
    # Convertit le nom de la source en minuscules
    cle: str = nom.lower()
    # Vérifie si la source a été désactivée explicitement par configuration
    if cle in desactivees:
        return False, "désactivée par configuration"
    # Récupère le statut de la source dans SOURCES.md
    statut: str | None = statuts.get(cle)
    # Vérifie si la source est répertoriée
    if statut is None:
        return False, "absente de SOURCES.md"
    # Vérifie si la source possède le statut 'validated'
    if statut != "validated":
        return False, f"statut « {statut} » dans SOURCES.md"
    # La source est validée et activée
    return True, "validated"


def est_source_validee(nom: str, chemin: Path | None = None) -> bool:
    """Vérifie si une source est marquée comme ``validated`` dans SOURCES.md.

    Args:
        nom: Nom de la source à contrôler.
        chemin: Chemin optionnel vers ``SOURCES.md`` (racine du projet par défaut).

    Returns:
        ``True`` si le fichier existe et marque la source comme ``validated``.
    """
    # Utilise le fichier SOURCES.md à la racine du projet par défaut
    if chemin is None:
        chemin = Path(__file__).resolve().parent.parent / "SOURCES.md"
    # Retourne False si le fichier de registre n'existe pas
    if not chemin.exists():
        return False
    # Charge la table des statuts depuis le fichier
    statuts: dict[str, str] = charger_statuts_sources(chemin)
    # Vérifie la validation de la source
    active, _ = est_source_active(nom, statuts)
    # Retourne le résultat booléen
    return active


def _cle_colonne(cellule: str) -> str:
    """Normalise le nom d'une colonne de tableau Markdown.

    Args:
        cellule: Libellé de colonne du tableau des sources.

    Returns:
        Nom canonique de la colonne.
    """
    # Extrait le premier mot de la cellule en minuscules
    mot: str = cellule.lower().split(" ", 1)[0]
    # Mappe les alias français / anglais vers les clés standard
    return {"source": "name", "nom": "name", "statut": "status"}.get(mot, mot)

"""Configuration par variables d'environnement (voir ``.env.example``)."""

# Module pour accéder aux variables d'environnement du système
import os

# Type Mapping pour manipuler des dictionnaires immuables ou clés-valeurs
from collections.abc import Mapping

# Décorateurs et fonctions pour déclarer des classes de données
from dataclasses import dataclass, field

# Classe Path pour manipuler les chemins de fichiers de façon portable
from pathlib import Path

# Chaîne d'identification par défaut pour les requêtes HTTP
AGENT_UTILISATEUR_DEFAUT: str = "ThreatMap/1.0 (+https://github.com/thegrizzlyjs/ThreatMap)"


@dataclass(frozen=True)
class Parametres:
    """Paramètres globaux de configuration du pipeline."""

    # Chemin vers le fichier de base de données SQLite
    chemin_bd: str = "data/cybercarte.sqlite3"
    # Dossier où enregistrer les fichiers d'export générés
    dossier_export: Path = Path("web/data")
    # Chemin vers le fichier markdown décrivant les sources
    fichier_sources: Path = Path("SOURCES.md")
    # Délai d'attente en secondes entre deux requêtes HTTP
    delai_requete: float = 1.0
    # Nombre maximal de tentatives pour une requête HTTP en échec
    tentatives_max: int = 3
    # Temps maximal d'attente en secondes par requête HTTP
    delai_attente: float = 30.0
    # En-tête User-Agent envoyé lors des requêtes HTTP
    agent_utilisateur: str = AGENT_UTILISATEUR_DEFAUT
    # Ensemble des noms de sources désactivées
    sources_desactivees: frozenset[str] = field(default_factory=frozenset)
    # Clé d'API optionnelle pour le service Ransomware.live
    cle_api_ransomware_live: str | None = None
    fin_synthese: int | None = None
    # Clé HMAC facultative, injectée par l'environnement pour les exclusions persistantes
    cle_hmac: str | None = None

    def __post_init__(self) -> None:
        """Refuse les délais non bornés et les nombres de reprises invalides."""
        if not (0 < self.delai_attente <= 300 and 0 <= self.delai_requete <= 300):
            raise ValueError("Délais HTTP hors limites")
        if not 0 <= self.tentatives_max <= 10:
            raise ValueError("Nombre de reprises hors limites")

    @classmethod
    def depuis_env(cls, env: Mapping[str, str] | None = None) -> "Parametres":
        """Instancie les paramètres en lisant les variables d'environnement.

        Args:
            env: Dictionnaire de variables à lire (``os.environ`` par défaut).

        Returns:
            Instance immuable de ``Parametres`` résolue depuis l'environnement.
        """
        # Utilise os.environ si aucun dictionnaire d'environnement n'est fourni
        env = os.environ if env is None else env
        # Récupère la liste des sources désactivées sous forme de chaîne
        desactivees = env.get("CYBERCARTE_DISABLED_SOURCES", "")
        # Instancie et retourne l'objet Parametres avec les valeurs résolues
        return cls(
            # Récupère le chemin de base de données ou la valeur par défaut
            chemin_bd=env.get("CYBERCARTE_DB_PATH", cls.chemin_bd),
            # Récupère le dossier d'export ou la valeur par défaut
            dossier_export=Path(env.get("CYBERCARTE_EXPORT_DIR", str(cls.dossier_export))),
            # Récupère le fichier des sources ou la valeur par défaut
            fichier_sources=Path(env.get("CYBERCARTE_SOURCES_FILE", str(cls.fichier_sources))),
            # Convertit et récupère le délai entre requêtes
            delai_requete=max(1.0, float(env.get("CYBERCARTE_REQUEST_DELAY", cls.delai_requete))),
            # Convertit et récupère le nombre de tentatives
            tentatives_max=int(env.get("CYBERCARTE_MAX_RETRIES", cls.tentatives_max)),
            # Convertit et récupère le timeout
            delai_attente=float(env.get("CYBERCARTE_TIMEOUT", cls.delai_attente)),
            # Récupère l'agent utilisateur personnalisé ou par défaut
            agent_utilisateur=env.get("CYBERCARTE_USER_AGENT", cls.agent_utilisateur),
            # Construit le frozenset des sources désactivées nettoyées
            sources_desactivees=frozenset(
                nom.strip().lower() for nom in desactivees.split(",") if nom.strip()
            ),
            # Récupère la clé d'API Ransomware.live ou None si vide
            cle_api_ransomware_live=(env.get("RANSOMWARE_LIVE_API_KEY") or None)
            if not env.get("DYNO") or "THREATMAP_COUNT_UNTIL" in env
            else None,
            fin_synthese=int(env["THREATMAP_COUNT_UNTIL"])
            if "THREATMAP_COUNT_UNTIL" in env
            else None,
            # Récupère la clé HMAC sans fournir de valeur par défaut codée en dur
            cle_hmac=env.get("THREATMAP_HMAC_KEY") or None,
        )

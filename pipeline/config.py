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
DEFAULT_USER_AGENT: str = "CyberCarteFR/0.1 (+https://github.com/thegrizzlyjs/ThreatMap)"


@dataclass(frozen=True)
class Settings:
    """Paramètres globaux de configuration du pipeline."""

    # Chemin vers le fichier de base de données SQLite
    db_path: str = "data/cybercarte.sqlite3"
    # Dossier où stocker les données brutes téléchargées
    raw_dir: Path = Path("data/raw")
    # Dossier où enregistrer les fichiers d'export générés
    export_dir: Path = Path("web/data")
    # Chemin vers le fichier markdown décrivant les sources
    sources_file: Path = Path("SOURCES.md")
    # Délai d'attente en secondes entre deux requêtes HTTP
    request_delay: float = 1.0
    # Nombre maximal de tentatives pour une requête HTTP en échec
    max_retries: int = 3
    # Temps maximal d'attente en secondes par requête HTTP
    timeout: float = 30.0
    # En-tête User-Agent envoyé lors des requêtes HTTP
    user_agent: str = DEFAULT_USER_AGENT
    # Ensemble des noms de sources désactivées
    disabled_sources: frozenset[str] = field(default_factory=frozenset)
    # Clé d'API optionnelle pour le service Ransomware.live
    ransomware_live_api_key: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        """Instancie les paramètres en lisant les variables d'environnement."""
        # Utilise os.environ si aucun dictionnaire d'environnement n'est fourni
        env = os.environ if env is None else env
        # Récupère la liste des sources désactivées sous forme de chaîne
        disabled = env.get("CYBERCARTE_DISABLED_SOURCES", "")
        # Instancie et retourne l'objet Settings avec les valeurs résolues
        return cls(
            # Récupère le chemin de base de données ou la valeur par défaut
            db_path=env.get("CYBERCARTE_DB_PATH", cls.db_path),
            # Récupère le dossier de données brutes ou la valeur par défaut
            raw_dir=Path(env.get("CYBERCARTE_RAW_DIR", str(cls.raw_dir))),
            # Récupère le dossier d'export ou la valeur par défaut
            export_dir=Path(env.get("CYBERCARTE_EXPORT_DIR", str(cls.export_dir))),
            # Récupère le fichier des sources ou la valeur par défaut
            sources_file=Path(env.get("CYBERCARTE_SOURCES_FILE", str(cls.sources_file))),
            # Convertit et récupère le délai entre requêtes
            request_delay=float(env.get("CYBERCARTE_REQUEST_DELAY", cls.request_delay)),
            # Convertit et récupère le nombre de tentatives
            max_retries=int(env.get("CYBERCARTE_MAX_RETRIES", cls.max_retries)),
            # Convertit et récupère le timeout
            timeout=float(env.get("CYBERCARTE_TIMEOUT", cls.timeout)),
            # Récupère l'user agent personnalisé ou par défaut
            user_agent=env.get("CYBERCARTE_USER_AGENT", cls.user_agent),
            # Construit le frozenset des sources désactivées nettoyées
            disabled_sources=frozenset(
                name.strip().lower() for name in disabled.split(",") if name.strip()
            ),
            # Récupère la clé d'API Ransomware.live ou None si vide
            ransomware_live_api_key=env.get("RANSOMWARE_LIVE_API_KEY") or None,
        )

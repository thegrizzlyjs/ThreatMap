"""Couche d'accès aux données : seul module autorisé à contenir du SQL.

Les requêtes restent en SQL standard pour faciliter un passage à PostgreSQL.
"""

import json
import sqlite3
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, TypeVar

from pipeline.modeles import AvisSecurite, Vulnerabilite
from pipeline.securite import SecuriteDonnees, sha256_texte
from pipeline.stockage.base_donnees import executer_avec_reprise_verrou
from pipeline.stockage.enregistrements import (
    EnregistrementElementBrut,
    EnregistrementEvenementVerification,
    EnregistrementExecutionCollecteur,
    EnregistrementIncident,
    EnregistrementOrganisation,
    EnregistrementSourceIncident,
)

_T = TypeVar("_T")


def maintenant_utc() -> str:
    """Retourne la date et l'heure UTC courante au format ISO 8601.

    Returns:
        Chaîne horodatée UTC au format ``AAAA-MM-JJTHH:MM:SSZ``.
    """
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Depot:
    """Gestionnaire de persistance et d'accès aux données relationnelles."""

    def __init__(self, conn: sqlite3.Connection, securite: SecuriteDonnees | None = None) -> None:
        """Initialise le dépôt avec une connexion de base de données.

        Args:
            conn: Connexion SQLite du pipeline.
            securite: Service de pseudonymisation des exclusions.
        """
        # Conserve la référence à la connexion SQLite
        self.conn: sqlite3.Connection = conn
        self.securite: SecuriteDonnees | None = securite
        self._verrou = threading.RLock()
        self._profondeur_savepoint: int = 0

    def _executer_ecriture(self, operation: Callable[[], _T]) -> _T:
        """Sérialise une écriture via verrou réentrant et reprises sur contention SQLite.

        Args:
            operation: Écriture à exécuter avec reprise sur verrou SQLite.

        Returns:
            Valeur renvoyée par l'opération après succès.
        """
        with self._verrou:
            return executer_avec_reprise_verrou(operation)

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Exécute un bloc d'opérations dans une transaction SQLite isolée ou un savepoint.

        Utilise ``BEGIN IMMEDIATE`` au niveau racine pour éviter les promotions de verrous
        concurrentes (deadlocks WAL) et bascule sur un ``SAVEPOINT`` nommé si une
        transaction est déjà ouverte.

        Yields:
            Contrôle à l'appelant pendant la durée de la transaction active.
        """
        with self._verrou:
            if not self.conn.in_transaction:
                executer_avec_reprise_verrou(lambda: self.conn.execute("BEGIN IMMEDIATE"))
                try:
                    yield
                except BaseException:
                    if self.conn.in_transaction:
                        self.conn.rollback()
                    raise
                executer_avec_reprise_verrou(self.conn.commit)
                return

            self._profondeur_savepoint += 1
            nom_savepoint = f"depot_tx_{self._profondeur_savepoint}"
            self.conn.execute(f"SAVEPOINT {nom_savepoint}")
            try:
                yield
            except BaseException:
                if self.conn.in_transaction:
                    self.conn.execute(f"ROLLBACK TO SAVEPOINT {nom_savepoint}")
                    self.conn.execute(f"RELEASE SAVEPOINT {nom_savepoint}")
                raise
            finally:
                self._profondeur_savepoint -= 1
            self.conn.execute(f"RELEASE SAVEPOINT {nom_savepoint}")

    def valider(self) -> None:
        """Valide la transaction SQL en cours."""
        self._executer_ecriture(self.conn.commit)

    def ajouter_evenement_audit(
        self,
        *,
        identifiant_operateur: str,
        type_operation: str,
        empreinte_enregistrement: str,
    ) -> int:
        """Ajoute une ligne au journal d'audit append-only.

        Args:
            identifiant_operateur: Identifiant pseudonyme de l'opérateur.
            type_operation: Nature de l'opération journalisée.
            empreinte_enregistrement: Empreinte SHA-256 hexadécimale associée.

        Returns:
            Identifiant numérique attribué à la nouvelle entrée d'audit.
        """
        curseur = self._executer_ecriture(
            lambda: self.conn.execute(
                "INSERT INTO audit_log (horodatage_utc, identifiant_operateur, type_operation, "
                "empreinte_enregistrement) VALUES (?, ?, ?, ?)",
                (
                    maintenant_utc(),
                    identifiant_operateur,
                    type_operation,
                    empreinte_enregistrement,
                ),
            )
        )
        return _dernier_id_insere(curseur)

    # Organisations -----------------------------------------------------

    def enregistrer_organisation(
        self,
        *,
        name: str,
        normalized_name: str,
        domain: str | None = None,
        siren: str | None = None,
        sector: str | None = None,
        naf_code: str | None = None,
        commune_code: str | None = None,
        commune_name: str | None = None,
        department_code: str | None = None,
        latitude: float | None = None,
        longitude: float | None = None,
        match_method: str | None = None,
        match_confidence: float | None = None,
        siret_siege: str | None = None,
        code_naf: str | None = None,
        secteur_macro: str | None = None,
        resolution_confidence: float | None = None,
        tranche_effectif_salarie: str | None = None,
        categorie_entreprise: str | None = None,
        naf_version: str | None = None,
        critical_sector_match: bool = False,
        location_precision: Literal["L1", "L2", "L3", "L4"] | None = None,
    ) -> int:
        """Crée l'organisation, ou la met à jour si le SIREN existe déjà.

        Args:
            name: Dénomination légale ou commerciale publique.
            normalized_name: Dénomination normalisée pour la recherche et l'unicité.
            domain: Domaine web principal de l'organisation.
            siren: Numéro SIREN à neuf chiffres éventuel.
            sector: Libellé ou section sectorielle historique.
            naf_code: Code NAF associé à l'unité ou au siège.
            commune_code: Code INSEE de la commune du siège.
            commune_name: Nom officiel de la commune.
            department_code: Code départemental INSEE.
            latitude: Latitude WGS84 du centroïde ou du siège.
            longitude: Longitude WGS84 du centroïde ou du siège.
            match_method: Méthode de rapprochement utilisée.
            match_confidence: Indice de confiance du rapprochement.
            siret_siege: Numéro SIRET du siège à quatorze chiffres.
            code_naf: Code NAF consolidé (repli sur ``naf_code`` si omis).
            secteur_macro: Macro-secteur prioritaire dérivé du code NAF.
            resolution_confidence: Score de résolution retenu pour l'organisation.
            tranche_effectif_salarie: Code INSEE de tranche d'effectif salarié.
            categorie_entreprise: Catégorie d'entreprise (``PME``, ``ETI``, ``GE``).
            naf_version: Version de nomenclature NAF utilisée.
            critical_sector_match: Indique l'appartenance à un secteur critique.
            location_precision: Niveau de précision géographique (``L1`` à ``L4``).

        Returns:
            Identifiant primaire de l'organisation créée ou mise à jour.
        """
        # Horodatage courant
        maintenant: str = maintenant_utc()
        # Tuple des valeurs à insérer ou mettre à jour
        valeurs = (
            name,
            normalized_name,
            domain,
            siren,
            sector,
            naf_code,
            commune_code,
            commune_name,
            department_code,
            latitude,
            longitude,
            match_method,
            match_confidence,
            siret_siege,
            code_naf if code_naf is not None else naf_code,
            secteur_macro,
            resolution_confidence if resolution_confidence is not None else match_confidence,
            tranche_effectif_salarie,
            categorie_entreprise,
            naf_version,
            int(critical_sector_match),
            location_precision,
        )
        if siren:

            def _upsert_par_siren() -> int:
                """Crée ou actualise l'organisation correspondant au SIREN dans la transaction.

                Returns:
                    Identifiant de l'organisation créée ou mise à jour.

                Raises:
                    RuntimeError: Si la relecture par SIREN échoue après l'écriture.
                """
                self.conn.execute(
                    "INSERT INTO organizations (name, normalized_name, domain, siren, sector, "
                    "naf_code, commune_code, commune_name, department_code, latitude, longitude, "
                    "match_method, match_confidence, siret_siege, code_naf, secteur_macro, "
                    "resolution_confidence, tranche_effectif_salarie, categorie_entreprise, "
                    "naf_version, critical_sector_match, location_precision, "
                    "created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
                    "?, ?) "
                    "ON CONFLICT (siren) DO UPDATE SET "
                    "name = excluded.name, normalized_name = excluded.normalized_name, "
                    "domain = excluded.domain, sector = excluded.sector, "
                    "naf_code = excluded.naf_code, commune_code = excluded.commune_code, "
                    "commune_name = excluded.commune_name, "
                    "department_code = excluded.department_code, latitude = excluded.latitude, "
                    "longitude = excluded.longitude, match_method = excluded.match_method, "
                    "match_confidence = excluded.match_confidence, "
                    "siret_siege = excluded.siret_siege, code_naf = excluded.code_naf, "
                    "secteur_macro = excluded.secteur_macro, "
                    "resolution_confidence = excluded.resolution_confidence, "
                    "tranche_effectif_salarie = excluded.tranche_effectif_salarie, "
                    "categorie_entreprise = excluded.categorie_entreprise, "
                    "naf_version = excluded.naf_version, "
                    "critical_sector_match = excluded.critical_sector_match, "
                    "location_precision = excluded.location_precision, "
                    "updated_at = excluded.updated_at",
                    (*valeurs, maintenant, maintenant),
                )
                ligne = self.conn.execute(
                    "SELECT id FROM organizations WHERE siren = ?", (siren,)
                ).fetchone()
                if ligne is None:
                    raise RuntimeError("L'organisation insérée par SIREN est introuvable.")
                return int(ligne["id"])

            return self._executer_ecriture(_upsert_par_siren)

        # Sinon, effectue une nouvelle insertion sans SIREN
        curseur = self._executer_ecriture(
            lambda: self.conn.execute(
                "INSERT INTO organizations (name, normalized_name, domain, siren, sector, "
                "naf_code, commune_code, commune_name, department_code, latitude, longitude, "
                "match_method, match_confidence, siret_siege, code_naf, secteur_macro, "
                "resolution_confidence, tranche_effectif_salarie, categorie_entreprise, "
                "naf_version, critical_sector_match, location_precision, "
                "created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (*valeurs, maintenant, maintenant),
            )
        )
        # Retourne l'identifiant de la nouvelle ligne
        return _dernier_id_insere(curseur)

    def obtenir_organisation(self, organization_id: int) -> EnregistrementOrganisation | None:
        """Récupère une organisation par son identifiant unique.

        Args:
            organization_id: Identifiant numérique primaire de l'organisation.

        Returns:
            Enregistrement typé de l'organisation, ou ``None`` si introuvable.
        """
        # Exécute la requête de sélection par ID
        ligne = self.conn.execute(
            f"SELECT {_COLONNES_ORG} FROM organizations WHERE id = ?", (organization_id,)
        ).fetchone()
        # Retourne l'enregistrement typé ou None
        return _organisation_depuis_ligne(ligne) if ligne else None

    def obtenir_organisation_par_siren(self, siren: str) -> EnregistrementOrganisation | None:
        """Récupère une organisation par son numéro SIREN.

        Args:
            siren: Numéro SIREN à neuf chiffres recherché.

        Returns:
            Enregistrement typé de l'organisation, ou ``None`` si absent.
        """
        # Exécute la requête de sélection par SIREN
        ligne = self.conn.execute(
            f"SELECT {_COLONNES_ORG} FROM organizations WHERE siren = ?", (siren,)
        ).fetchone()
        # Retourne l'enregistrement typé ou None
        return _organisation_depuis_ligne(ligne) if ligne else None

    # Éléments bruts ----------------------------------------------------

    def inserer_element_brut(
        self, *, source: str, external_id: str, payload: str, collected_at: str | None = None
    ) -> tuple[int, bool]:
        """Insère un élément brut. Renvoie ``(id, créé)`` ; ne duplique jamais.

        Args:
            source: Nom officiel de la source collectée.
            external_id: Identifiant stable de l'élément dans la source.
            payload: Charge utile JSON sérialisée à persister.
            collected_at: Horodatage UTC optionnel de collecte (courant par défaut).

        Returns:
            Couple ``(raw_item_id, est_nouveau)`` garantissant l'idempotence.
        """
        horodatage = collected_at or maintenant_utc()
        empreinte = sha256_texte(payload)

        def _inserer() -> tuple[int, bool]:
            """Insère l'élément brut ou retrouve son identifiant en cas de doublon.

            Returns:
                Identifiant de la ligne et booléen indiquant sa création.

            Raises:
                RuntimeError: Si la ligne en conflit reste introuvable.
            """
            curseur = self.conn.execute(
                "INSERT INTO raw_items (source, external_id, payload, payload_sha256, "
                "collected_at) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT (source, external_id) DO NOTHING",
                (source, external_id, payload, empreinte, horodatage),
            )
            if curseur.rowcount == 1:
                return _dernier_id_insere(curseur), True
            existant = self.conn.execute(
                "SELECT id FROM raw_items WHERE source = ? AND external_id = ?",
                (source, external_id),
            ).fetchone()
            if existant is None:
                raise RuntimeError("L'élément brut existant est introuvable après conflit.")
            return int(existant["id"]), False

        return self._executer_ecriture(_inserer)

    def inserer_elements_bruts(
        self,
        elements: Sequence[tuple[str, str, str]],
        *,
        collected_at: str | None = None,
    ) -> tuple[int, int]:
        """Insère atomiquement un lot d'éléments bruts avec idempotence garantie.

        Args:
            elements: Séquence de triplets ``(source, external_id, payload)``.
            collected_at: Horodatage UTC partagé optionnel pour le lot.

        Returns:
            Couple ``(elements_vus, elements_inseres)`` pour ce lot.
        """
        if not elements:
            return 0, 0
        horodatage = collected_at or maintenant_utc()
        nouveaux = 0
        with self.transaction():
            for source, external_id, payload in elements:
                curseur = self.conn.execute(
                    "INSERT INTO raw_items (source, external_id, payload, payload_sha256, "
                    "collected_at) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT (source, external_id) DO UPDATE SET "
                    "payload=excluded.payload, payload_sha256=excluded.payload_sha256, "
                    "collected_at=excluded.collected_at, processed_at=NULL "
                    "WHERE raw_items.source IN ('CERT-FR','CISA KEV') "
                    "AND raw_items.payload_sha256 != excluded.payload_sha256",
                    (source, external_id, payload, sha256_texte(payload), horodatage),
                )
                nouveaux += int(curseur.rowcount == 1)
        return len(elements), nouveaux

    def lister_elements_bruts_non_traites(self, source: str) -> list[EnregistrementElementBrut]:
        """Liste les éléments bruts d'une source qui n'ont pas encore été traités.

        Args:
            source: Nom de la source dont extraire les éléments en attente.

        Returns:
            Liste ordonnée par identifiant des éléments bruts non traités.
        """
        # Sélectionne les éléments où processed_at est NULL
        lignes = self.conn.execute(
            f"SELECT {_COLONNES_BRUTES} FROM raw_items WHERE source = ? AND processed_at IS NULL "
            "ORDER BY id",
            (source,),
        ).fetchall()
        # Convertit les lignes en instances de EnregistrementElementBrut
        return [EnregistrementElementBrut(**dict(ligne)) for ligne in lignes]

    def marquer_element_brut_traite(self, raw_item_id: int) -> None:
        """Marque un élément brut comme traité en lui associant l'heure courante.

        Args:
            raw_item_id: Identifiant primaire de l'élément brut dans ``raw_items``.
        """
        self._executer_ecriture(
            lambda: self.conn.execute(
                "UPDATE raw_items SET processed_at = ? WHERE id = ?",
                (maintenant_utc(), raw_item_id),
            )
        )

    # Incidents ---------------------------------------------------------

    def creer_incident(
        self,
        *,
        identifiant_incident: str,
        victim_name: str,
        normalized_name: str,
        threat_type: str,
        first_claim_date: str,
        verification_status: str,
        domain: str | None = None,
        group_name: str | None = None,
        organization_id: int | None = None,
        corroboration_score: int | None = None,
        claimed_sector: str | None = None,
    ) -> str:
        """Crée un nouvel incident en base de données.

        Args:
            identifiant_incident: Identifiant textuel unique de l'incident.
            victim_name: Nom déclaré de l'entité ciblée.
            normalized_name: Nom normalisé utilisé pour le rapprochement.
            threat_type: Type de menace (ex. ``ransomware``).
            first_claim_date: Date ISO ``AAAA-MM-JJ`` de première revendication.
            verification_status: Statut initial de vérification.
            domain: Nom de domaine web éventuel.
            group_name: Nom du groupe revendicateur.
            organization_id: Clé étrangère vers ``organizations`` si résolue.
            corroboration_score: Score de corroboration optionnel.
            claimed_sector: Secteur déclaré dans la revendication initiale.

        Returns:
            Identifiant ``identifiant_incident`` persisté.
        """
        # Horodatage actuel
        maintenant: str = maintenant_utc()
        # Exécute la requête d'insertion idempotente de l'incident
        self._executer_ecriture(
            lambda: self.conn.execute(
                "INSERT INTO incidents (id, organization_id, victim_name, normalized_name, domain, "
                "threat_type, group_name, first_claim_date, verification_status, "
                "corroboration_score, claimed_sector, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (id) DO NOTHING",
                (
                    identifiant_incident,
                    organization_id,
                    victim_name,
                    normalized_name,
                    domain,
                    threat_type,
                    group_name,
                    first_claim_date,
                    verification_status,
                    corroboration_score,
                    claimed_sector,
                    maintenant,
                    maintenant,
                ),
            )
        )
        # Retourne l'identifiant de l'incident inséré
        return identifiant_incident

    def obtenir_incident(self, identifiant_incident: str) -> EnregistrementIncident | None:
        """Récupère un incident par son identifiant unique.

        Args:
            identifiant_incident: Identifiant unique de l'incident recherché.

        Returns:
            Enregistrement typé de l'incident, ou ``None`` s'il n'existe pas.
        """
        # Sélectionne l'incident correspondant
        ligne = self.conn.execute(
            f"SELECT {_COLONNES_INCIDENTS} FROM incidents WHERE id = ?", (identifiant_incident,)
        ).fetchone()
        # Retourne l'enregistrement typé ou None
        return EnregistrementIncident(**dict(ligne)) if ligne else None

    def lister_incidents(self) -> list[EnregistrementIncident]:
        """Retourne la liste de tous les incidents par ordre antéchronologique.

        Returns:
            Liste des incidents non exclus, triés par date décroissante.
        """
        return list(self.iterer_incidents())

    def iterer_incidents(self, taille_page: int = 500) -> Iterator[EnregistrementIncident]:
        """Parcourt les incidents par pages en omettant les cibles exclues.

        Args:
            taille_page: Nombre maximal de lignes récupérées par lot SQLite.

        Yields:
            Enregistrements d'incidents non couverts par une exclusion active.

        Raises:
            ValueError: Si ``taille_page`` est inférieur à un.
            RuntimeError: Si des exclusions sont actives sans clé HMAC.
        """
        if taille_page < 1:
            raise ValueError("La taille de page doit être positive.")
        from pipeline.conformite.exclusion_engine import ExclusionEngine

        if self.securite is None and self.empreintes_exclusions_actives():
            raise RuntimeError("THREATMAP_HMAC_KEY requise pour appliquer les exclusions")
        exclusions = ExclusionEngine(depot=self)
        curseur = self.conn.execute(
            f"SELECT {_COLONNES_INCIDENTS} FROM incidents ORDER BY first_claim_date DESC, id"
        )
        while lignes := curseur.fetchmany(taille_page):
            for ligne in lignes:
                incident = EnregistrementIncident(**dict(ligne))
                org = (
                    self.obtenir_organisation(incident.organization_id)
                    if incident.organization_id
                    else None
                )
                if exclusions.est_element_exclu(
                    incident.id,
                    {
                        "victim": incident.victim_name,
                        "domain": incident.domain,
                        "organization": org.name if org else None,
                        "siren": org.siren if org else None,
                        "website": org.domain if org else None,
                    },
                ):
                    continue
                yield incident

    def empreintes_exclusions_actives(self) -> set[str]:
        """Retourne les empreintes des exclusions actives et non expirées.

        Returns:
            Ensemble des empreintes HMAC actuellement opposables à l'export.
        """
        lignes = self.conn.execute(
            "SELECT empreinte_cible FROM exclusions_droit_reponse "
            "WHERE statut = 'ACTIF' AND (date_expiration IS NULL OR date_expiration > ?)",
            (maintenant_utc(),),
        ).fetchall()
        return {str(ligne[0]) for ligne in lignes}

    def rechercher_incidents(
        self, *, normalized_name: str | None = None, domain: str | None = None
    ) -> list[EnregistrementIncident]:
        """Incidents dont le nom normalisé OU le domaine correspond.

        Args:
            normalized_name: Dénomination normalisée recherchée.
            domain: Domaine web normalisé recherché.

        Returns:
            Liste ordonnée des incidents correspondant à au moins un critère.
        """
        # Liste des clauses WHERE
        clauses: list[str] = []
        # Paramètres associés aux clauses
        parametres: list[Any] = []
        # Ajoute le critère de nom normalisé si fourni
        if normalized_name:
            clauses.append("normalized_name = ?")
            parametres.append(normalized_name)
        # Ajoute le critère de domaine si fourni
        if domain:
            clauses.append("domain = ?")
            parametres.append(domain)
        # Retourne une liste vide si aucun critère n'est spécifié
        if not clauses:
            return []
        # Exécute la requête de recherche combinée
        lignes = self.conn.execute(
            f"SELECT {_COLONNES_INCIDENTS} FROM incidents WHERE {' OR '.join(clauses)} "
            "ORDER BY first_claim_date, id",
            parametres,
        ).fetchall()
        # Retourne les incidents trouvés
        return [EnregistrementIncident(**dict(ligne)) for ligne in lignes]

    def mettre_a_jour_incident(self, identifiant_incident: str, **champs: Any) -> None:
        """Met à jour les champs spécifiés d'un incident.

        Args:
            identifiant_incident: Identifiant de l'incident à modifier.
            **champs: Colonnes autorisées et leurs nouvelles valeurs.

        Raises:
            ValueError: Si un nom de colonne fourni ne figure pas dans la liste blanche.
        """
        # Ensemble des colonnes modifiables
        autorisees: set[str] = {
            "organization_id",
            "victim_name",
            "domain",
            "group_name",
            "first_claim_date",
            "verification_status",
            "corroboration_score",
            "claimed_sector",
        }
        # Détecte d'éventuels champs interdits
        inconnus: set[str] = set(champs) - autorisees
        if inconnus:
            raise ValueError(f"Champs non modifiables : {sorted(inconnus)}")
        # Ne rien faire si aucun champ n'est fourni
        if not champs:
            return
        # Construit la clause d'affectation SQL
        affectations: str = ", ".join(f"{nom} = ?" for nom in champs)
        # Exécute la mise à jour
        self._executer_ecriture(
            lambda: self.conn.execute(
                f"UPDATE incidents SET {affectations}, updated_at = ? WHERE id = ?",
                (*champs.values(), maintenant_utc(), identifiant_incident),
            )
        )

    # Sources d'un incident ---------------------------------------------

    def ajouter_source_incident(
        self,
        *,
        identifiant_incident: str,
        source_name: str,
        source_type: str,
        url: str,
        published_at: str,
        raw_item_id: int | None = None,
    ) -> bool:
        """Rattache une source à un incident. Renvoie ``False`` si elle y était déjà.

        Args:
            identifiant_incident: Identifiant de l'incident concerné.
            source_name: Nom officiel de la source.
            source_type: Catégorie de source (``claim_aggregator``, ``press``, etc.).
            url: Lien public de la source.
            published_at: Date ou horodatage ISO de publication.
            raw_item_id: Clé étrangère optionnelle vers ``raw_items``.

        Returns:
            ``True`` si la source a été ajoutée, ``False`` en cas de doublon d'URL.
        """
        # Insère la source en ignorant les doublons grâce à la clause ON CONFLICT
        curseur = self._executer_ecriture(
            lambda: self.conn.execute(
                "INSERT INTO incident_sources (incident_id, raw_item_id, source_name, source_type, "
                "url, published_at) VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (incident_id, url) DO NOTHING",
                (identifiant_incident, raw_item_id, source_name, source_type, url, published_at),
            )
        )
        # Retourne True si une ligne a été insérée
        return curseur.rowcount == 1

    def lister_sources_incident(
        self, identifiant_incident: str
    ) -> list[EnregistrementSourceIncident]:
        """Retourne la liste ordonnée des sources rattachées à un incident.

        Args:
            identifiant_incident: Identifiant de l'incident interrogé.

        Returns:
            Liste des sources associées triées chronologiquement.
        """
        # Sélectionne les sources associées à l'incident
        lignes = self.conn.execute(
            "SELECT id, incident_id, raw_item_id, source_name, source_type, url, published_at "
            "FROM incident_sources WHERE incident_id = ? ORDER BY published_at, id",
            (identifiant_incident,),
        ).fetchall()
        # Convertit les lignes en objets EnregistrementSourceIncident
        return [
            EnregistrementSourceIncident(
                **{
                    **{k: v for k, v in dict(ligne).items() if k != "incident_id"},
                    "identifiant_incident": ligne["incident_id"],
                }
            )
            for ligne in lignes
        ]

    # Vérification -----------------------------------------------------

    def ajouter_evenement_verification(
        self,
        *,
        identifiant_incident: str,
        status: str,
        reason: str,
        source_url: str | None = None,
        occurred_at: str | None = None,
    ) -> int:
        """Enregistre un événement d'évaluation du statut de vérification.

        Args:
            identifiant_incident: Identifiant de l'incident évalué.
            status: Statut de vérification attribué.
            reason: Explication factuelle du changement ou constat initial.
            source_url: URL justificative optionnelle.
            occurred_at: Horodatage UTC optionnel (courant par défaut).

        Returns:
            Identifiant numérique de l'événement inséré.
        """
        # Insère l'événement de vérification
        curseur = self._executer_ecriture(
            lambda: self.conn.execute(
                "INSERT INTO verification_events (incident_id, status, occurred_at, reason, "
                "source_url) VALUES (?, ?, ?, ?, ?)",
                (identifiant_incident, status, occurred_at or maintenant_utc(), reason, source_url),
            )
        )
        # Retourne l'identifiant de l'événement inséré
        return _dernier_id_insere(curseur)

    def lister_evenements_verification(
        self, identifiant_incident: str
    ) -> list[EnregistrementEvenementVerification]:
        """Retourne l'historique chronologique des événements de vérification d'un incident.

        Args:
            identifiant_incident: Identifiant de l'incident consulté.

        Returns:
            Liste des événements de vérification triés par date et identifiant.
        """
        # Sélectionne les événements triés par horodatage
        lignes = self.conn.execute(
            "SELECT id, incident_id, status, occurred_at, reason, source_url "
            "FROM verification_events WHERE incident_id = ? ORDER BY occurred_at, id",
            (identifiant_incident,),
        ).fetchall()
        # Convertit les lignes en objets EnregistrementEvenementVerification
        return [
            EnregistrementEvenementVerification(
                **{
                    **{k: v for k, v in dict(ligne).items() if k != "incident_id"},
                    "identifiant_incident": ligne["incident_id"],
                }
            )
            for ligne in lignes
        ]

    # Exécutions des collecteurs ----------------------------------------

    def demarrer_execution_collecteur(self, source: str, *, status: str = "running") -> int:
        """Enregistre le démarrage de l'exécution d'un collecteur.

        Args:
            source: Nom officiel de la source exécutée.
            status: Statut initial de suivi (``running`` ou ``skipped``).

        Returns:
            Identifiant numérique de l'exécution créée dans ``collector_runs``.
        """
        # Insère une entrée de suivi de run
        curseur = self._executer_ecriture(
            lambda: self.conn.execute(
                "INSERT INTO collector_runs (source, started_at, status) VALUES (?, ?, ?)",
                (source, maintenant_utc(), status),
            )
        )
        # Retourne l'identifiant du run
        return _dernier_id_insere(curseur)

    def terminer_execution_collecteur(
        self,
        run_id: int,
        *,
        status: str,
        items_seen: int = 0,
        items_new: int = 0,
        responses: int = 0,
        error: str | None = None,
    ) -> None:
        """Clôture une exécution de collecteur avec ses métriques et son statut final.

        Args:
            run_id: Identifiant de l'exécution ouverte par ``demarrer_execution_collecteur``.
            status: Statut final (``success``, ``skipped`` ou ``failed``).
            items_seen: Nombre total d'éléments observés.
            items_new: Nombre de nouveaux éléments persistés.
            responses: Nombre de réponses HTTP reçues durant l'exécution.
            error: Message d'erreur ou motif d'exclusion éventuel.
        """
        # Met à jour l'enregistrement du run
        self._executer_ecriture(
            lambda: self.conn.execute(
                "UPDATE collector_runs SET finished_at = ?, status = ?, items_seen = ?, "
                "items_new = ?, responses = ?, error = ? WHERE id = ?",
                (maintenant_utc(), status, items_seen, items_new, responses, error, run_id),
            )
        )

    def lister_executions_collecteurs(
        self, source: str | None = None
    ) -> list[EnregistrementExecutionCollecteur]:
        """Liste les exécutions passées de collecteurs, optionnellement filtrées par source.

        Args:
            source: Nom optionnel de la source pour restreindre l'historique.

        Returns:
            Liste des enregistrements d'exécution triés par identifiant.
        """
        # Prépare la requête de base
        requete: str = (
            "SELECT id, source, started_at, finished_at, status, items_seen, items_new, "
            "responses, error FROM collector_runs"
        )
        # Paramètres de filtre
        parametres: tuple[str, ...] = ()
        # Ajoute le filtre de source si spécifié
        if source is not None:
            requete += " WHERE source = ?"
            parametres = (source,)
        # Exécute la requête
        lignes = self.conn.execute(requete + " ORDER BY id", parametres).fetchall()
        # Convertit les lignes en EnregistrementExecutionCollecteur
        return [EnregistrementExecutionCollecteur(**dict(ligne)) for ligne in lignes]

    # Cache des API publiques -------------------------------------------

    def obtenir_cache(
        self, namespace: str, key: str, *, max_age_days: int | None = None
    ) -> str | None:
        """Récupère une valeur mise en cache sous réserve de validité temporelle.

        Args:
            namespace: Espace de noms logique du cache.
            key: Clé identifiant l'entrée dans cet espace de noms.
            max_age_days: Durée maximale de validité en jours (sans expiration si ``None``).

        Returns:
            Chaîne stockée si présente et valide, sinon ``None``.
        """
        # Sélectionne la valeur et son horodatage de collecte
        ligne = self.conn.execute(
            "SELECT value, fetched_at FROM lookup_cache WHERE namespace = ? AND cache_key = ?",
            (namespace, key),
        ).fetchone()
        # Retourne None si la clé n'existe pas
        if ligne is None:
            return None
        # Contrôle l'expiration si une durée maximale est définie
        if max_age_days is not None:
            # Parse la date d'enregistrement
            date_collecte: datetime = datetime.strptime(
                ligne["fetched_at"], "%Y-%m-%dT%H:%M:%SZ"
            ).replace(tzinfo=UTC)
            maintenant = datetime.now(UTC)
            # Invalide la valeur si elle a expiré
            if maintenant - date_collecte >= timedelta(days=max_age_days):
                return None
            # Renouvelle le TTL uniquement pour les caches à expiration glissante.
            self.conn.execute(
                "UPDATE lookup_cache SET fetched_at = ? WHERE namespace = ? AND cache_key = ?",
                (maintenant.strftime("%Y-%m-%dT%H:%M:%SZ"), namespace, key),
            )
        # Retourne la valeur stockée
        return str(ligne["value"])

    def enregistrer_cache(self, namespace: str, key: str, value: str) -> None:
        """Enregistre ou met à jour une valeur dans le cache avec horodatage UTC.

        Args:
            namespace: Espace de noms logique du cache.
            key: Clé identifiant l'entrée dans cet espace de noms.
            value: Valeur sérialisée à persister.
        """
        # Insère ou met à jour la valeur et son horodatage
        self._executer_ecriture(
            lambda: self.conn.execute(
                "INSERT INTO lookup_cache (namespace, cache_key, value, fetched_at) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT (namespace, cache_key) DO UPDATE SET value = excluded.value, "
                "fetched_at = excluded.fetched_at",
                (namespace, key, value, maintenant_utc()),
            )
        )

    # Vulnérabilités ----------------------------------------------------

    def enregistrer_vulnerabilite(self, vulnerabilite: Vulnerabilite) -> None:
        """Insère ou met à jour une vulnérabilité du catalogue.

        Args:
            vulnerabilite: Modèle validé de vulnérabilité à persister.
        """
        v = vulnerabilite
        self._executer_ecriture(
            lambda: self.conn.execute(
                "INSERT INTO vulnerabilities (cve_id, vendor_project, product, name, "
                "short_description, required_action, date_added, due_date, known_ransomware_use, "
                "cwes, source_name, source_url, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (cve_id) DO UPDATE SET vendor_project = excluded.vendor_project, "
                "product = excluded.product, name = excluded.name, "
                "short_description = excluded.short_description, "
                "required_action = excluded.required_action, date_added = excluded.date_added, "
                "due_date = excluded.due_date, "
                "known_ransomware_use = excluded.known_ransomware_use, "
                "cwes = excluded.cwes, source_url = excluded.source_url, "
                "updated_at = excluded.updated_at",
                (
                    v.cve_id,
                    v.vendor_project,
                    v.product,
                    v.name,
                    v.short_description,
                    v.required_action,
                    v.date_added.isoformat(),
                    v.due_date.isoformat() if v.due_date else None,
                    int(v.known_ransomware_use),
                    json.dumps(v.cwes),
                    v.source_name,
                    str(v.source_url),
                    maintenant_utc(),
                ),
            )
        )

    def lister_vulnerabilites(self) -> list[Vulnerabilite]:
        """Retourne l'ensemble des vulnérabilités triées par date d'ajout décroissante.

        Returns:
            Liste des vulnérabilités validées présentes en base.
        """
        lignes = self.conn.execute(
            "SELECT cve_id, vendor_project, product, name, short_description, required_action, "
            "date_added, due_date, known_ransomware_use, cwes, source_name, source_url "
            "FROM vulnerabilities ORDER BY date_added DESC, cve_id"
        ).fetchall()
        return [
            Vulnerabilite.model_validate(
                {
                    **dict(ligne),
                    "cwes": json.loads(ligne["cwes"]),
                    "known_ransomware_use": bool(ligne["known_ransomware_use"]),
                }
            )
            for ligne in lignes
        ]

    # Publications d'autorités ------------------------------------------

    def enregistrer_avis(self, avis: AvisSecurite) -> None:
        """Insère ou met à jour un avis ou une alerte de sécurité d'autorité.

        Args:
            avis: Modèle validé d'avis de sécurité à persister.
        """
        a = avis
        self._executer_ecriture(
            lambda: self.conn.execute(
                "INSERT INTO advisories (url, source_name, kind, title, published_at, excerpt, "
                "cves, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (url) DO UPDATE SET title = excluded.title, "
                "published_at = excluded.published_at, excerpt = excluded.excerpt, "
                "cves = excluded.cves, updated_at = excluded.updated_at",
                (
                    str(a.url),
                    a.source_name,
                    a.kind,
                    a.title,
                    a.published_at.isoformat(),
                    a.extraire_resume,
                    json.dumps(a.cves),
                    maintenant_utc(),
                ),
            )
        )

    def lister_avis(self) -> list[AvisSecurite]:
        """Retourne la liste ordonnée des avis d'autorités par date de publication décroissante.

        Returns:
            Liste des avis de sécurité validés présents en base.
        """
        lignes = self.conn.execute(
            "SELECT url, source_name, kind, title, published_at, excerpt, cves "
            "FROM advisories ORDER BY published_at DESC, url"
        ).fetchall()
        return [
            AvisSecurite.model_validate(
                {
                    **dict(ligne),
                    "cves": json.loads(ligne["cves"]),
                }
            )
            for ligne in lignes
        ]


# Colonnes de sélection de la table organizations
_COLONNES_ORG: str = (
    "id, name, normalized_name, domain, siren, sector, naf_code, commune_code, commune_name, "
    "department_code, latitude, longitude, match_method, match_confidence, siret_siege, "
    "code_naf, secteur_macro, resolution_confidence, tranche_effectif_salarie, "
    "categorie_entreprise, naf_version, critical_sector_match, location_precision"
)

# Colonnes de sélection de la table raw_items
_COLONNES_BRUTES: str = (
    "id, source, external_id, payload, payload_sha256, collected_at, processed_at"
)

# Colonnes de sélection de la table incidents
_COLONNES_INCIDENTS: str = (
    "id, organization_id, victim_name, normalized_name, domain, threat_type, group_name, "
    "first_claim_date, verification_status, corroboration_score, claimed_sector, created_at, "
    "updated_at"
)


def _dernier_id_insere(curseur: sqlite3.Cursor) -> int:
    """Extrait l'identifiant auto-incrémenté généré par une insertion SQL.

    Args:
        curseur: Curseur utilisé pour l'insertion.

    Returns:
        Identifiant SQLite de la dernière insertion.

    Raises:
        RuntimeError: Si SQLite ne fournit aucun identifiant après insertion.
    """
    if curseur.lastrowid is None:
        raise RuntimeError("L'insertion n'a pas renvoyé d'identifiant.")
    return curseur.lastrowid


def _organisation_depuis_ligne(ligne: sqlite3.Row) -> EnregistrementOrganisation:
    """Convertit les colonnes d'organisation enregistrement, y compris les booléens SQLite.

    Args:
        ligne: Enregistrement SQLite de l'organisation.

    Returns:
        Organisation typée issue de la ligne.
    """
    valeurs: dict[str, Any] = dict(ligne)
    valeurs["critical_sector_match"] = bool(valeurs["critical_sector_match"])
    return EnregistrementOrganisation(**valeurs)

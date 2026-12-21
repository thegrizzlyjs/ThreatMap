"""Moteur de corrélation et calcul du score de vérification des incidents."""

import ipaddress
import re
import unicodedata
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta
from hashlib import sha256
from math import exp, isfinite, log
from statistics import fmean, pstdev
from typing import Literal
from urllib.parse import urlsplit

from pipeline.modeles import AvisSecurite, Incident, StatutVerification, Vulnerabilite

TypeCorrelation = Literal["explicit", "inferred"]
RaisonCorrelation = Literal["cve_explicit", "cve_inferred", "sector_exposure"]
StatutTension = Literal["normal", "warning", "critical"]
TendanceMenace = Literal["increasing", "decreasing", "stable"]


@dataclass(frozen=True)
class IncidentAnalytique:
    """Projection minimale des attributs publics nécessaires aux agrégats statistiques."""

    id: str
    department: str | None
    threat_type: str
    group: str | None
    first_claim_date: date
    verification_status: str
    sector: str | None
    critical_sector_match: bool = False


@dataclass(frozen=True)
class StatistiqueDepartement:
    """Indice de tension, activité récente et anomalie d'un département."""

    index: float
    status: StatutTension
    active_incidents_count: int
    trend_percentage: float
    anomaly_score: float
    anomaly_detected: bool


@dataclass(frozen=True)
class StatistiqueActeurMenace:
    """Volumes glissants et vélocité d'une attribution de groupe revendiquée."""

    actor: str
    attacks_7d: int
    attacks_30d: int
    trend: TendanceMenace
    rank_change_7d: int | None
    rank_change_30d: int | None
    volume_change_7d_percentage: float | None
    volume_change_30d_percentage: float | None


@dataclass(frozen=True)
class AlerteAnalytique:
    """Alerte territoriale statistique sans attribution non étayée."""

    id: str
    severity: Literal["CRITICAL"]
    department: str
    sector: str
    summary: str
    correlated_cve: tuple[str, ...] = ()


@dataclass(frozen=True)
class SyntheseAnalytique:
    """Blocs analytiques immuables intégrés à l'export des statistiques."""

    departments_summary: Mapping[str, StatistiqueDepartement]
    top_threat_actors: tuple[StatistiqueActeurMenace, ...]
    critical_alerts: tuple[AlerteAnalytique, ...]


@dataclass(frozen=True)
class LienCorrelation:
    """Lien analytique immuable; une inférence n'est jamais une confirmation d'incident."""

    incident_id: str
    correlation_type: TypeCorrelation
    correlation_reason: RaisonCorrelation
    score: float
    cve_id: str | None = None
    cve_inferred: str | None = None
    advisory_urls: tuple[str, ...] = ()
    evidence: str = ""

    def __post_init__(self) -> None:
        """Garantit un score fini et dans l'intervalle contractuel.

        Raises:
            ValueError: Si le score ou la nature du lien contredit le type de corrélation.
        """
        if not isfinite(self.score) or not 0.0 <= self.score <= 1.0:
            raise ValueError("Le score de corrélation doit être compris entre 0 et 1.")
        if self.correlation_type == "explicit" and self.score != 1.0:
            raise ValueError("Une correspondance CVE explicite a un score de 1.0.")
        if self.correlation_type == "inferred" and self.correlation_reason == "cve_explicit":
            raise ValueError("Une jointure CVE explicite ne peut pas être inférée.")


@dataclass(frozen=True)
class CampagneCve:
    """Association de campagne documentée, limitée à une fenêtre d'activité connue."""

    groupes: tuple[str, ...]
    cve_id: str
    active_from: date
    active_until: date
    score: float = 0.75

    def __post_init__(self) -> None:
        """Valide la fenêtre de campagne et son score d'inférence.

        Raises:
            ValueError: Si les dates, le score ou la référence CVE sont invalides.
        """
        if self.active_until < self.active_from:
            raise ValueError("La date de fin de campagne précède sa date de début.")
        if not isfinite(self.score) or not 0.0 <= self.score <= 1.0:
            raise ValueError("Le score de campagne doit être compris entre 0 et 1.")
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", self.cve_id, re.IGNORECASE) is None:
            raise ValueError("L'association de campagne doit référencer une CVE valide.")


# Association contextuelle : elle n'affirme pas que chaque victime a été exploitée par cette CVE.
CAMPAGNES_CVE_PAR_DEFAUT: tuple[CampagneCve, ...] = (
    CampagneCve(
        groupes=("LockBit 3.0", "LockBit3"),
        cve_id="CVE-2023-4966",
        active_from=date(2023, 10, 1),
        active_until=date(2024, 1, 31),
    ),
)

_SECTEURS: dict[str, str] = {
    "sante": "Santé",
    "health": "Santé",
    "healthcare": "Santé",
    "collectivite administration": "Collectivités & Administration",
    "collectivites administration": "Collectivités & Administration",
    "collectivites": "Collectivités & Administration",
    "administration publique": "Collectivités & Administration",
    "energie": "Énergie",
    "energy": "Énergie",
    "industrie critique": "Industrie Critique",
    "industrie": "Industrie Critique",
    "numerique telecoms": "Numérique & Télécoms",
    "numerique telecom": "Numérique & Télécoms",
    "telecoms": "Numérique & Télécoms",
    "telecommunications": "Numérique & Télécoms",
}

_TECHNOLOGIES_PAR_SECTEUR: dict[str, tuple[str, ...]] = {
    "Santé": ("pacs", "dicom", "vpn ssl"),
    "Collectivités & Administration": (
        "microsoft exchange",
        "exchange server",
        "messagerie sur site",
        "on premise mail",
    ),
    "Énergie": ("scada", "systeme de controle industriel"),
    "Industrie Critique": (
        "scada",
        "systeme industriel",
        "vpn ssl",
        "citrix",
    ),
    "Numérique & Télécoms": (
        "citrix",
        "vpn ssl",
        "telecommunications",
        "reseau de telecommunication",
    ),
}

_MOTIF_CVE: re.Pattern[str] = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_MOTIF_HACHAGE_HEX: re.Pattern[str] = re.compile(
    r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$",
    re.IGNORECASE,
)
_MOTIF_DOMAINE: re.Pattern[str] = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_SENTINELLES_NULLES: frozenset[str] = frozenset({"", "null", "none", "n/a", "unknown", "inconnu"})
_MOTIF_SEVERITE_CRITIQUE: re.Pattern[str] = re.compile(
    r"\b(?:severite|severity|criticite|criticality)\b.{0,30}\b(?:critique|critical)\b"
)


def normaliser_indicateur(valeur: str | None) -> str | None:
    """Normalise un indicateur technique public (CVE, hachage, IP publique, domaine).

    Les valeurs nulles/sentinelles et les adresses IP non publiques (privées, loopback,
    lien local, multicast, réservées) sont rejetées pour éviter collisions et fuites PII.

    Args:
        valeur: Chaîne brute candidate (CVE, empreinte hexadécimale, IP ou domaine/URL).

    Returns:
        Forme canonique normalisée de l'indicateur, ou ``None`` si invalide ou exclue.
    """
    if valeur is None:
        return None
    brute = valeur.strip()
    if brute.casefold() in _SENTINELLES_NULLES:
        return None

    cve = _normaliser_cve(brute)
    if cve is not None:
        return cve

    if _MOTIF_HACHAGE_HEX.fullmatch(brute):
        return brute.lower()

    candidat_ip = brute.split("%", 1)[0].strip("[]")
    try:
        adresse = ipaddress.ip_address(candidat_ip)
    except ValueError:
        adresse = None
    if adresse is not None:
        if isinstance(adresse, ipaddress.IPv6Address) and adresse.ipv4_mapped is not None:
            adresse = adresse.ipv4_mapped
        if not adresse.is_global:
            return None
        return adresse.compressed

    domaine = _normaliser_domaine_indicateur(brute)
    if domaine is not None:
        return domaine
    return None


def dedupliquer_indicateurs(indicateurs: Sequence[str | None]) -> tuple[str, ...]:
    """Normalise, filtre, déduplique et trie une séquence d'indicateurs techniques.

    Args:
        indicateurs: Séquence brute pouvant contenir doublons, casse mixte et ``None``.

    Returns:
        Tuple trié des indicateurs canoniques distincts et valides.
    """
    uniques: set[str] = set()
    for indicateur in indicateurs:
        normalise = normaliser_indicateur(indicateur)
        if normalise is not None:
            uniques.add(normalise)
    return tuple(sorted(uniques))


def _normaliser_domaine_indicateur(valeur: str) -> str | None:
    """Extrait un nom de domaine public normalisé depuis un domaine ou une URL.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Domaine normalisé ou None si l'indicateur est rejeté.
    """
    texte = valeur.strip().casefold()
    if not texte or " " in texte:
        return None
    if "://" in texte:
        hote = urlsplit(texte).hostname or ""
    else:
        hote = texte.split("/", 1)[0].split(":", 1)[0]
    hote = hote.rstrip(".").removeprefix("www.")
    if not hote or hote.endswith(".onion"):
        return None
    if _MOTIF_DOMAINE.fullmatch(hote):
        return hote
    return None


def recouper_avis_kev(
    avis: Sequence[AvisSecurite], vulnerabilites: Sequence[Vulnerabilite]
) -> tuple[str, ...]:
    """Recoupe les CVE citées par le CERT-FR avec le catalogue KEV complet.

    Cette intersection documentaire ne confirme aucun incident.

    Args:
        avis: Avis de sécurité à analyser.
        vulnerabilites: Entrées du catalogue KEV.

    Returns:
        Identifiants CVE communs aux deux sources, uniques et triés.
    """
    kev = {v.cve_id for v in vulnerabilites}
    return tuple(
        sorted({cve.upper() for a in avis if a.source_name == "CERT-FR" for cve in a.cves} & kev)
    )


def correler_menaces_vulnerabilites(
    incidents: Sequence[Incident],
    avis: Sequence[AvisSecurite],
    vulnerabilites: Sequence[Vulnerabilite],
    *,
    severites_avis: Mapping[str, str] | None = None,
    campagnes_cve: Sequence[CampagneCve] = CAMPAGNES_CVE_PAR_DEFAUT,
    fenetre_jours: int = 14,
) -> tuple[LienCorrelation, ...]:
    """Construit un graphe déterministe de liens CVE et d'exposition sectorielle.

    Les jointures explicites exigent une CVE identique dans un signal incident et le catalogue
    KEV. Les jointures par campagne ou secteur sont toujours étiquetées ``inferred``; elles ne
    modifient jamais le statut de vérification des incidents.

    Args:
        incidents: Incidents consolidés à enrichir sans mutation.
        avis: Publications d'autorités, dont les avis CERT-FR.
        vulnerabilites: Entrées du catalogue CISA KEV.
        severites_avis: Sévérités validées par URL d'avis; le texte est utilisé seulement s'il
            contient lui-même une indication explicite de criticité.
        campagnes_cve: Associations groupe/CVE et fenêtres de campagne configurées.
        fenetre_jours: Delta maximal en jours pour les corrélations temporelles.

    Returns:
        Les liens dédupliqués et triés de manière stable.

    Raises:
        ValueError: Si la fenêtre temporelle est négative.
    """
    if fenetre_jours < 0:
        raise ValueError("La fenêtre de corrélation ne peut pas être négative.")

    incidents_uniques = _dedupliquer_incidents(incidents)

    kev_par_cve = {
        cve: vulnerabilite
        for vulnerabilite in vulnerabilites
        if (cve := _normaliser_cve(vulnerabilite.cve_id)) is not None
    }
    avis_par_cve: dict[str, set[str]] = defaultdict(set)
    for publication in avis:
        if publication.source_name.strip().casefold() != "cert-fr":
            continue
        for cve in publication.cves:
            cve_normalisee = _normaliser_cve(cve)
            if cve_normalisee is not None:
                avis_par_cve[cve_normalisee].add(str(publication.url))

    liens: list[LienCorrelation] = []
    cves_explicites_par_incident: dict[str, set[str]] = defaultdict(set)
    for incident in incidents_uniques:
        cves_signalees = {
            cve
            for signal in incident.technical_signals
            if (cve := _normaliser_cve(signal.cve_id)) is not None
        }
        for cve in sorted(cves_signalees & kev_par_cve.keys()):
            cves_explicites_par_incident[incident.id].add(cve)
            avis_associes = tuple(sorted(avis_par_cve.get(cve, set())))
            liens.append(
                LienCorrelation(
                    incident_id=incident.id,
                    correlation_type="explicit",
                    correlation_reason="cve_explicit",
                    score=1.0,
                    cve_id=cve,
                    advisory_urls=avis_associes,
                    evidence="CVE identique dans un signal incident et le catalogue CISA KEV.",
                )
            )

    campagnes_par_groupe: dict[str, list[CampagneCve]] = defaultdict(list)
    campagnes_vues: set[tuple[str, str, date, date, float]] = set()
    for campagne in campagnes_cve:
        cve_campagne = _normaliser_cve(campagne.cve_id)
        if cve_campagne is None:
            continue
        for groupe in campagne.groupes:
            groupe_normalise = _normaliser_groupe(groupe)
            cle_campagne = (
                groupe_normalise,
                cve_campagne,
                campagne.active_from,
                campagne.active_until,
                campagne.score,
            )
            if groupe_normalise and cle_campagne not in campagnes_vues:
                campagnes_vues.add(cle_campagne)
                campagnes_par_groupe[groupe_normalise].append(campagne)

    for incident in incidents_uniques:
        groupe = _normaliser_groupe(incident.group)
        for campagne in campagnes_par_groupe.get(groupe, []):
            cve = _normaliser_cve(campagne.cve_id)
            if (
                cve is None
                or cve not in kev_par_cve
                or not kev_par_cve[cve].known_ransomware_use
                or not campagne.active_from <= incident.first_claim_date <= campagne.active_until
                or cve in cves_explicites_par_incident.get(incident.id, set())
            ):
                continue
            liens.append(
                LienCorrelation(
                    incident_id=incident.id,
                    correlation_type="inferred",
                    correlation_reason="cve_inferred",
                    score=campagne.score,
                    cve_id=cve,
                    cve_inferred=cve,
                    advisory_urls=tuple(sorted(avis_par_cve.get(cve, set()))),
                    evidence=(
                        f"Groupe associé à {cve} pendant la fenêtre de campagne; "
                        "l'exploitation de cette victime n'est pas établie."
                    ),
                )
            )

    liens.extend(
        _correlations_exposition_sectorielle(
            incidents_uniques,
            avis,
            severites_avis or {},
            fenetre_jours,
        )
    )
    liens_dedupliques: dict[
        tuple[str, TypeCorrelation, RaisonCorrelation, str | None], LienCorrelation
    ] = {}
    for lien in liens:
        cle = (lien.incident_id, lien.correlation_type, lien.correlation_reason, lien.cve_id)
        existant = liens_dedupliques.get(cle)
        if existant is None or (
            lien.score,
            lien.advisory_urls,
            lien.evidence,
        ) > (
            existant.score,
            existant.advisory_urls,
            existant.evidence,
        ):
            liens_dedupliques[cle] = lien

    resultat = sorted(
        liens_dedupliques.values(),
        key=lambda lien: (
            lien.incident_id,
            lien.correlation_type,
            lien.correlation_reason,
            lien.cve_id or "",
            lien.advisory_urls,
        ),
    )
    return tuple(resultat)


@dataclass(frozen=True)
class _ActiviteAvis:
    """Statistiques d'activité associées à un avis critique et un secteur cible."""

    published_at: date
    advisory_url: str
    count_recent: int
    count_baseline: int


def _correlations_exposition_sectorielle(
    incidents: Sequence[Incident],
    avis: Sequence[AvisSecurite],
    severites_avis: Mapping[str, str],
    fenetre_jours: int,
) -> list[LienCorrelation]:
    """Crée au plus un lien contextuel par incident, indexé par secteur et date.

    Args:
        incidents: Incidents pris en compte dans le calcul.
        avis: Avis de sécurité à analyser.
        severites_avis: Sévérités indexées par avis.
        fenetre_jours: Écart temporel maximal en jours.

    Returns:
        Liens entre incidents et avis visant leur secteur.
    """
    evenements_par_secteur: dict[str, list[date]] = defaultdict(list)
    secteur_par_incident: dict[str, str] = {}
    for incident in incidents:
        if _normaliser_menace(incident.threat_type) != "ransomware":
            continue
        secteur = _normaliser_secteur(incident.sector)
        if secteur is None:
            continue
        evenements_par_secteur[secteur].append(incident.first_claim_date)
        secteur_par_incident[incident.id] = secteur

    for dates in evenements_par_secteur.values():
        dates.sort()

    activites_par_secteur: dict[str, dict[date, _ActiviteAvis]] = defaultdict(dict)
    for publication in avis:
        if publication.source_name.strip().casefold() != "cert-fr":
            continue
        if not _avis_est_critique(publication, severites_avis):
            continue
        secteurs_cibles = _secteurs_cibles_avis(publication)
        for secteur in secteurs_cibles:
            dates_incidents = evenements_par_secteur.get(secteur, [])
            if not dates_incidents:
                continue
            date_avis = publication.published_at
            debut_recent = date_avis - timedelta(days=fenetre_jours)
            fin_recent = date_avis + timedelta(days=fenetre_jours)
            debut_reference = date_avis - timedelta(days=3 * fenetre_jours)
            fin_reference = debut_recent
            count_recent = bisect_right(dates_incidents, fin_recent) - bisect_left(
                dates_incidents, debut_recent
            )
            count_baseline = bisect_left(dates_incidents, fin_reference) - bisect_left(
                dates_incidents, debut_reference
            )
            if count_recent <= count_baseline:
                continue
            activite = _ActiviteAvis(
                published_at=date_avis,
                advisory_url=str(publication.url),
                count_recent=count_recent,
                count_baseline=count_baseline,
            )
            existante = activites_par_secteur[secteur].get(date_avis)
            if existante is None or _cle_activite(activite) < _cle_activite(existante):
                activites_par_secteur[secteur][date_avis] = activite

    dates_avis_par_secteur: dict[str, list[date]] = {}
    activites_ordonnees: dict[str, list[_ActiviteAvis]] = {}
    for secteur, activites_par_date in activites_par_secteur.items():
        dates_avis = sorted(activites_par_date)
        dates_avis_par_secteur[secteur] = dates_avis
        activites_ordonnees[secteur] = [activites_par_date[jour] for jour in dates_avis]

    resultats: list[LienCorrelation] = []
    for incident in incidents:
        secteur = secteur_par_incident.get(incident.id)
        if secteur is None:
            continue
        dates_avis = dates_avis_par_secteur.get(secteur, [])
        if not dates_avis:
            continue
        position = bisect_left(dates_avis, incident.first_claim_date)
        candidats = [
            index
            for index in (position - 1, position)
            if 0 <= index < len(dates_avis)
            and abs((dates_avis[index] - incident.first_claim_date).days) <= fenetre_jours
        ]
        if not candidats:
            continue
        activites = activites_ordonnees[secteur]
        activite = min(
            (activites[index] for index in candidats),
            key=lambda item: (
                abs((item.published_at - incident.first_claim_date).days),
                -item.count_recent + item.count_baseline,
                item.advisory_url,
            ),
        )
        delta = abs((activite.published_at - incident.first_claim_date).days)
        croissance = (activite.count_recent - activite.count_baseline) / max(
            activite.count_recent, activite.count_baseline, 1
        )
        proximite = 1.0 - delta / (fenetre_jours + 1)
        score = round(min(0.95, 0.5 + 0.2 * proximite + 0.2 * croissance), 3)
        resultats.append(
            LienCorrelation(
                incident_id=incident.id,
                correlation_type="inferred",
                correlation_reason="sector_exposure",
                score=score,
                advisory_urls=(activite.advisory_url,),
                evidence=(
                    f"Avis critique visant {secteur}; {activite.count_recent} incident(s) "
                    f"sur la fenêtre contre {activite.count_baseline} en période de référence; "
                    f"écart de {delta} jour(s). Exposition contextuelle, non preuve d'exploitation."
                ),
            )
        )
    return resultats


def _normaliser_cve(valeur: str | None) -> str | None:
    """Retourne une CVE normalisée uniquement si le champ contient une identité exacte.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Identifiant canonique ou None si le format est invalide.
    """
    if valeur is None:
        return None
    cve = valeur.strip().upper()
    return cve if _MOTIF_CVE.fullmatch(cve) else None


def _normaliser_groupe(valeur: str | None) -> str:
    """Normalise un nom de groupe pour comparer les alias sans rapprochement flou.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Clé de comparaison du groupe.
    """
    if valeur is None:
        return ""
    normalise = re.sub(r"[^a-z0-9]+", " ", _normaliser_texte(valeur)).strip()
    if normalise in _SENTINELLES_NULLES:
        return ""
    return normalise


def _dedupliquer_incidents(incidents: Sequence[Incident]) -> tuple[Incident, ...]:
    """Déduplique les incidents d'entrée par identifiant en fusionnant leurs signaux.

    Args:
        incidents: Incidents pris en compte dans le calcul.

    Returns:
        Incidents uniques avec leurs signaux fusionnés.
    """
    par_id: dict[str, Incident] = {}
    for incident in incidents:
        existant = par_id.get(incident.id)
        if existant is None:
            par_id[incident.id] = incident
            continue
        signaux = tuple(
            sorted(
                {*existant.technical_signals, *incident.technical_signals},
                key=lambda s: (
                    s.detected_at,
                    s.signal_type,
                    _normaliser_cve(s.cve_id) or "",
                    s.source_feed or "",
                ),
            )
        )
        par_id[incident.id] = existant.model_copy(
            update={
                "technical_signals": signaux,
                "first_claim_date": min(existant.first_claim_date, incident.first_claim_date),
                "sector": existant.sector or incident.sector,
                "group": (existant.group if _normaliser_groupe(existant.group) else incident.group),
            }
        )
    return tuple(par_id.values())


def _normaliser_menace(valeur: str) -> str:
    """Normalise le type de menace fourni par un modèle ou une énumération.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Libellé normalisé du type de menace.
    """
    return str(valeur).strip().casefold()


def _normaliser_secteur(valeur: str | None) -> str | None:
    """Projette un libellé de secteur ou un code de division NAF vers les macro-secteurs.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Macro-secteur correspondant au libellé ou au code NAF.
    """
    if not valeur:
        return None
    libelle = _normaliser_texte(valeur)
    if libelle in _SECTEURS:
        return _SECTEURS[libelle]
    chiffres = re.sub(r"\D", "", libelle)
    if len(chiffres) >= 2:
        division = int(chiffres[:2])
        if division in {86, 87}:
            return "Santé"
        if division == 35:
            return "Énergie"
        if division == 84:
            return "Collectivités & Administration"
        if 19 <= division <= 33:
            return "Industrie Critique"
        if division in {61, 62, 63}:
            return "Numérique & Télécoms"
    return None


def _normaliser_texte(valeur: str) -> str:
    """Retire accents et ponctuation pour comparer des libellés français déterministement.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Libellé prêt pour la comparaison.
    """
    sans_accents = "".join(
        caractere
        for caractere in unicodedata.normalize("NFKD", valeur.casefold())
        if not unicodedata.combining(caractere)
    )
    return re.sub(r"[^a-z0-9]+", " ", sans_accents).strip()


def _avis_est_critique(avis: AvisSecurite, severites: Mapping[str, str]) -> bool:
    """N'accepte que le niveau critique explicite ou une mention de sévérité non ambiguë.

    Args:
        avis: Avis de sécurité à analyser.
        severites: Niveaux de sévérité disponibles pour les avis.

    Returns:
        True si l'avis présente un niveau critique explicite.
    """
    severite = severites.get(str(avis.url))
    if severite is not None:
        return _normaliser_texte(severite) in {"critique", "critical"}
    texte = _normaliser_texte(f"{avis.title} {avis.extraire_resume}")
    return _MOTIF_SEVERITE_CRITIQUE.search(texte) is not None


def _secteurs_cibles_avis(avis: AvisSecurite) -> set[str]:
    """Déduit les secteurs associés aux technologies explicitement nommées dans l'avis.

    Args:
        avis: Avis de sécurité à analyser.

    Returns:
        Secteurs concernés par l'avis.
    """
    texte = f" {_normaliser_texte(f'{avis.title} {avis.extraire_resume}')} "
    return {
        secteur
        for secteur, technologies in _TECHNOLOGIES_PAR_SECTEUR.items()
        if any(f" {technologie} " in texte for technologie in technologies)
    }


def _cle_activite(activite: _ActiviteAvis) -> tuple[int, str]:
    """Choisit de manière stable l'avis au signal de hausse le plus élevé d'une même date.

    Args:
        activite: Activité sectorielle à classer.

    Returns:
        Clé de tri des activités sectorielles.
    """
    return (
        -(activite.count_recent - activite.count_baseline),
        activite.advisory_url,
    )


def calculer_synthese_analytique(
    incidents: Sequence[IncidentAnalytique],
    generated_at: date | datetime,
    *,
    top_n: int = 5,
) -> SyntheseAnalytique:
    """Calcule les indices départementaux, anomalies EARS et vélocités des groupes.

    Seuls les incidents confirmés contribuent à l'indice de tension. Les comptages qui
    agrègent des revendications non démenties restent explicitement qualifiés de revendications
    dans les libellés de groupes et les alertes territoriales.

    Args:
        incidents: Projection d'incidents visibles dans l'export public.
        generated_at: Date de référence du calcul; aucune donnée future n'est utilisée.
        top_n: Nombre maximal d'acteurs dans chacun des classements 7 et 30 jours.

    Returns:
        Les trois blocs de synthèse prêts à être fusionnés dans ``stats.json``.

    Raises:
        ValueError: Si ``top_n`` n'est pas strictement positif.
    """
    if top_n < 1:
        raise ValueError("top_n doit être strictement positif.")
    as_of = generated_at.date() if isinstance(generated_at, datetime) else generated_at
    incidents_uniques = _dedupliquer_incidents_analytiques(incidents)
    incidents_par_departement: dict[str, list[IncidentAnalytique]] = defaultdict(list)
    for incident in incidents_uniques:
        department = _normaliser_code_departement(incident.department)
        if department is not None and incident.first_claim_date <= as_of:
            incidents_par_departement[department].append(incident)

    departments_summary: dict[str, StatistiqueDepartement] = {}
    critical_alerts: list[AlerteAnalytique] = []
    current_start = as_of - timedelta(days=6)
    previous_start = as_of - timedelta(days=13)
    previous_end = as_of - timedelta(days=7)
    reference_start = as_of - timedelta(days=36)
    reference_end = as_of - timedelta(days=9)

    for department, department_incidents in sorted(incidents_par_departement.items()):
        daily_weighted_impact: dict[date, float] = defaultdict(float)
        current_incidents: list[IncidentAnalytique] = []
        current_count = 0
        previous_count = 0
        index = 0.0
        for incident in department_incidents:
            day = incident.first_claim_date
            statut_normalise = str(incident.verification_status or "").strip().casefold()
            if statut_normalise != "denied":
                if current_start <= day <= as_of:
                    current_count += 1
                    current_incidents.append(incident)
                elif previous_start <= day <= previous_end:
                    previous_count += 1
            impact = _poids_impact(incident)
            if impact <= 0.0:
                continue
            daily_weighted_impact[day] += impact
            age_days = (as_of - day).days
            index += impact * exp(-log(2.0) * age_days / 14.0)

        current_impact = _impact_fenetre(daily_weighted_impact, current_start, as_of)
        reference_values = [
            _impact_fenetre(
                daily_weighted_impact,
                end - timedelta(days=6),
                end,
            )
            for end in _jours_inclusifs(reference_start + timedelta(days=6), reference_end)
        ]
        moyenne_reference = fmean(reference_values) if reference_values else 0.0
        sigma_reference = max(pstdev(reference_values) if reference_values else 0.0, 0.5)
        anomaly_score = (current_impact - moyenne_reference) / sigma_reference
        anomaly_detected = current_count >= 2 and anomaly_score >= 2.0
        if previous_count == 0:
            trend_percentage = 100.0 if current_count else 0.0
        else:
            trend_percentage = (current_count - previous_count) / previous_count * 100.0
        status: StatutTension = (
            "critical" if index >= 5.0 else "warning" if index >= 2.0 else "normal"
        )
        departments_summary[department] = StatistiqueDepartement(
            index=round(max(index, 0.0), 8),
            status=status,
            active_incidents_count=current_count,
            trend_percentage=round(trend_percentage, 2),
            anomaly_score=round(anomaly_score, 4),
            anomaly_detected=anomaly_detected,
        )
        if anomaly_detected:
            sector_counts = Counter(
                _normaliser_secteur(incident.sector) or "Inconnu" for incident in current_incidents
            )
            sector = sorted(sector_counts, key=lambda value: (-sector_counts[value], value))[0]
            identifiant = sha256(f"{as_of.isoformat()}:{department}".encode()).hexdigest()[:10]
            critical_alerts.append(
                AlerteAnalytique(
                    id=f"ALT-{as_of:%Y%m%d}-{identifiant}",
                    severity="CRITICAL",
                    department=department,
                    sector=sector,
                    summary=(
                        "Anomalie statistique de signalements cyber; certaines entrées peuvent "
                        "être des revendications non confirmées."
                    ),
                )
            )

    top_threat_actors = _calculer_top_acteurs(incidents_uniques, as_of, top_n)
    return SyntheseAnalytique(
        departments_summary=departments_summary,
        top_threat_actors=top_threat_actors,
        critical_alerts=tuple(critical_alerts),
    )


def _dedupliquer_incidents_analytiques(
    incidents: Sequence[IncidentAnalytique],
) -> tuple[IncidentAnalytique, ...]:
    """Déduplique les projections analytiques par identifiant d'incident.

    Args:
        incidents: Incidents pris en compte dans le calcul.

    Returns:
        Incidents analytiques uniques par identifiant.
    """
    priorite_statut = {"claimed": 1, "corroborated": 2, "confirmed": 3, "denied": 4}
    par_id: dict[str, IncidentAnalytique] = {}
    for incident in incidents:
        existant = par_id.get(incident.id)
        if existant is None:
            par_id[incident.id] = incident
            continue
        statut_existant = str(existant.verification_status or "").strip().casefold()
        statut_nouveau = str(incident.verification_status or "").strip().casefold()
        statut_retenu = (
            incident.verification_status
            if priorite_statut.get(statut_nouveau, 0) > priorite_statut.get(statut_existant, 0)
            else existant.verification_status
        )
        par_id[incident.id] = replace(
            existant,
            department=existant.department or incident.department,
            group=existant.group if _normaliser_groupe(existant.group) else incident.group,
            first_claim_date=min(existant.first_claim_date, incident.first_claim_date),
            verification_status=statut_retenu,
            sector=existant.sector or incident.sector,
            critical_sector_match=(
                existant.critical_sector_match or incident.critical_sector_match
            ),
        )
    return tuple(par_id.values())


def _calculer_top_acteurs(
    incidents: Sequence[IncidentAnalytique], as_of: date, top_n: int
) -> tuple[StatistiqueActeurMenace, ...]:
    """Compare les périodes actuelles et précédentes pour chaque groupe revendiqué.

    Args:
        incidents: Incidents pris en compte dans le calcul.
        as_of: Date de référence du classement.
        top_n: Nombre maximal de groupes à retenir.

    Returns:
        Classement des groupes sur la période de référence.
    """
    current_7: Counter[str] = Counter()
    current_30: Counter[str] = Counter()
    previous_7: Counter[str] = Counter()
    previous_30: Counter[str] = Counter()
    libelles_par_cle: dict[str, Counter[str]] = defaultdict(Counter)
    for incident in incidents:
        libelle = (incident.group or "").strip()
        cle = _normaliser_groupe(libelle)
        if not cle:
            continue
        day = incident.first_claim_date
        statut_normalise = str(incident.verification_status or "").strip().casefold()
        if day > as_of or statut_normalise == "denied":
            continue
        libelles_par_cle[cle][libelle] += 1
        age = (as_of - day).days
        if age <= 6:
            current_7[cle] += 1
        elif 7 <= age <= 13:
            previous_7[cle] += 1
        if age <= 29:
            current_30[cle] += 1
        elif 30 <= age <= 59:
            previous_30[cle] += 1

    nom_affiche = {
        cle: sorted(variantes.items(), key=lambda item: (-item[1], item[0].casefold(), item[0]))[0][
            0
        ]
        for cle, variantes in libelles_par_cle.items()
    }
    rank_7 = _rangs_acteurs(current_7)
    rank_30 = _rangs_acteurs(current_30)
    old_rank_7 = _rangs_acteurs(previous_7)
    old_rank_30 = _rangs_acteurs(previous_30)
    selected = set(_top_acteurs(current_7, top_n)) | set(_top_acteurs(current_30, top_n))
    resultats: list[StatistiqueActeurMenace] = []
    for cle in sorted(
        selected,
        key=lambda value: (-current_30[value], -current_7[value], nom_affiche[value].casefold()),
    ):
        attacks_7d = current_7[cle]
        attacks_30d = current_30[cle]
        previous_7d = previous_7[cle]
        previous_30d = previous_30[cle]
        trend: TendanceMenace = (
            "increasing"
            if attacks_7d > previous_7d
            else "decreasing"
            if attacks_7d < previous_7d
            else "stable"
        )
        resultats.append(
            StatistiqueActeurMenace(
                actor=f"claimed by {nom_affiche[cle]} [status: claimed]",
                attacks_7d=attacks_7d,
                attacks_30d=attacks_30d,
                trend=trend,
                rank_change_7d=_changement_rang(old_rank_7.get(cle), rank_7.get(cle)),
                rank_change_30d=_changement_rang(old_rank_30.get(cle), rank_30.get(cle)),
                volume_change_7d_percentage=_variation_pourcentage(attacks_7d, previous_7d),
                volume_change_30d_percentage=_variation_pourcentage(attacks_30d, previous_30d),
            )
        )
    return tuple(resultats)


def _poids_impact(incident: IncidentAnalytique) -> float:
    """Retourne les poids spécifiés, sans faire d'une revendication une attaque confirmée.

    Args:
        incident: Incident à traiter.

    Returns:
        Poids combinant type de menace et criticité sectorielle.
    """
    if str(incident.verification_status or "").strip().casefold() != "confirmed":
        return 0.0
    menace = _normaliser_menace(incident.threat_type)
    if menace == "ransomware":
        poids_type = 1.0
    elif menace in {"ddos", "menace", "threat"}:
        poids_type = 0.4
    else:
        return 0.0
    secteur = _normaliser_secteur(incident.sector)
    if incident.critical_sector_match or secteur in {"Santé", "Énergie"}:
        poids_criticite = 2.0
    elif secteur == "Collectivités & Administration":
        poids_criticite = 1.5
    else:
        poids_criticite = 1.0
    return poids_type * poids_criticite


def _impact_fenetre(impacts: Mapping[date, float], debut: date, fin: date) -> float:
    """Calcule la tension pondérée d'une fenêtre avec une demi-vie de 14 jours.

    Args:
        impacts: Poids cumulés par date.
        debut: Premier jour inclus.
        fin: Dernier jour inclus.

    Returns:
        Impact calculé sur la période demandée.
    """
    total = sum(
        impact * exp(-log(2.0) * (fin - day).days / 14.0)
        for day, impact in impacts.items()
        if debut <= day <= fin
    )
    return max(total, 0.0)


def _jours_inclusifs(debut: date, fin: date) -> tuple[date, ...]:
    """Retourne les jours consécutifs d'une fenêtre bornée, extrémités incluses.

    Args:
        debut: Premier jour inclus.
        fin: Dernier jour inclus.

    Returns:
        Dates consécutives de la fenêtre, bornes incluses.
    """
    return tuple(debut + timedelta(days=offset) for offset in range((fin - debut).days + 1))


def _normaliser_code_departement(code: str | None) -> str | None:
    """Valide les codes départementaux métropolitains, corses et ultramarins.

    Args:
        code: Code départemental à vérifier.

    Returns:
        Code canonique ou None pour un code invalide.
    """
    if code is None:
        return None
    normalise = code.strip().upper()
    if re.fullmatch(r"(?:0[1-9]|1[0-9]|2[1-9]|[3-8][0-9]|9[0-5]|2A|2B|97[1-6])", normalise):
        return normalise
    return None


def _rangs_acteurs(comptages: Mapping[str, int]) -> dict[str, int]:
    """Classe les groupes par volume puis par nom pour garantir un ordre déterministe.

    Args:
        comptages: Nombre d'incidents par groupe.

    Returns:
        Rang de chaque groupe à partir de un.
    """
    return {
        group: rang
        for rang, (group, _) in enumerate(
            sorted(comptages.items(), key=lambda element: (-element[1], element[0].casefold())),
            start=1,
        )
    }


def _top_acteurs(comptages: Mapping[str, int], top_n: int) -> tuple[str, ...]:
    """Retourne un top-N stable à partir d'un compteur de groupes.

    Args:
        comptages: Nombre d'incidents par groupe.
        top_n: Nombre maximal de groupes à retenir.

    Returns:
        Noms des groupes classés par volume décroissant.
    """
    return tuple(
        group
        for group, _ in sorted(
            comptages.items(), key=lambda element: (-element[1], element[0].casefold())
        )[:top_n]
    )


def _changement_rang(previous: int | None, current: int | None) -> int | None:
    """Une valeur positive représente une progression par rapport à la période passée.

    Args:
        previous: Mesure de la période précédente.
        current: Mesure de la période courante.

    Returns:
        Gain de places ou None en l'absence de rang comparable.
    """
    if previous is None or current is None:
        return None
    return previous - current


def _variation_pourcentage(current: int, previous: int) -> float | None:
    """Retourne None si le volume passé est nul, car le pourcentage n'est pas défini.

    Args:
        current: Mesure de la période courante.
        previous: Mesure de la période précédente.

    Returns:
        Variation relative en pourcentage ou None si la base est nulle.
    """
    if previous == 0:
        return None
    return round((current - previous) / previous * 100.0, 2)


def calculer_score_corroboration(incident: Incident) -> tuple[int, str, StatutVerification]:
    """Calcule un score de corroboration explicable (0 à 100) et le statut mis à jour.

    Règles de corrélation et scoring :
    - Démenti explicite par l'organisation -> Statut 'denied', score abaissé
    - Confirmé par l'organisation ou autorités -> Statut 'confirmed', score élevé (+50 à +60)
    - Signaux techniques présents (DDoS, CVE, anomalies BGP, infostealers) -> +25 points
    - Couverture médiatique indépendante -> +15 points
    - Présence de SIREN / domaine vérifié -> +10 points

    Args:
        incident: Incident consolidé contenant revendications, signaux et sources.

    Returns:
        Tuple ``(score, justification, statut_verification)``.
    """
    # Score initial
    score: int = 0
    # Liste des justifications de points
    signals: list[str] = []

    # Vérification des démentis formels
    has_denial: bool = any(
        stmt.impact_acknowledged is False or stmt.data_leak_confirmed is False
        for stmt in incident.victim_statements
    )

    # Vérification des confirmations officielles
    has_confirmation: bool = any(
        stmt.impact_acknowledged is True or stmt.data_leak_confirmed is True
        for stmt in incident.victim_statements
    )

    # Si démenti et sans confirmation, retourne le statut denied
    if has_denial and not has_confirmation:
        return 10, "Démenti par l'organisation ou les autorités", "denied"

    # Revendication seule de base par un attaquant
    if incident.attacker_claims:
        score += 20
        signals.append("Revendication attaquant enregistrée (+20)")

    # Bonus si SIREN valide (9 chiffres) ou domaine public résolu
    siren_valide = bool(incident.siren and re.fullmatch(r"\d{9}", incident.siren.strip()))
    domaine_valide = normaliser_indicateur(incident.domain) is not None
    if siren_valide or domaine_valide:
        score += 10
        signals.append("Identifiant d'organisation/domaine résolu (+10)")

    # Bonus pour présence de signaux techniques dédupliqués
    signaux_uniques = {
        (
            signal.signal_type.strip().casefold(),
            _normaliser_cve(signal.cve_id) or "",
            (signal.source_feed or "").strip().casefold(),
            signal.detected_at,
        )
        for signal in incident.technical_signals
        if signal.signal_type.strip()
    }
    if signaux_uniques:
        tech_bonus: int = min(len(signaux_uniques) * 15, 30)
        score += tech_bonus
        signals.append(f"Signaux techniques corrélés (+{tech_bonus})")

    # Sources médias ou déclarations officielles dédupliquées par URL canonique
    media_urls = {
        str(source.url).strip().rstrip("/").casefold()
        for source in incident.sources
        if str(source.type).strip().casefold() in {"press", "media", "official_authority"}
    }
    if media_urls:
        media_bonus: int = min(len(media_urls) * 10, 20)
        score += media_bonus
        signals.append(f"Sources médias/officielles recensées (+{media_bonus})")

    # Bonus pour confirmation officielle
    if has_confirmation:
        score = max(score + 30, 80)
        signals.append("Confirmation officielle par la victime ou l'autorité (+30)")

    # Borne le score final entre 0 et 100
    score = min(max(score, 0), 100)

    # Détermination du statut de vérification final
    if has_confirmation or score >= 80:
        status: StatutVerification = "confirmed"
    elif score >= 50 or signaux_uniques or media_urls:
        status = "corroborated"
    else:
        status = "claimed"

    # Concatène les explications ou indique l'absence de signaux supplémentaires
    explanation: str = "; ".join(signals) if signals else "Aucun signal supplémentaire"
    # Retourne le score, le texte d'explication et le statut
    return score, explanation, status

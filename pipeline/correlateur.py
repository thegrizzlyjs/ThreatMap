"""Moteur de corrélation et calcul du score de vérification des incidents."""

# Modèles d'incident et statut de vérification
from pipeline.modeles import Incident, StatutVerification


def calculer_score_corroboration(incident: Incident) -> tuple[int, str, StatutVerification]:
    """Calcule un score de corroboration explicable (0 à 100) et le statut mis à jour.

    Règles de corrélation et scoring :
    - Démenti explicite par l'organisation -> Statut 'denied', score abaissé
    - Confirmé par l'organisation ou autorités -> Statut 'confirmed', score élevé (+50 à +60)
    - Signaux techniques présents (DDoS, CVE, anomalies BGP, infostealers) -> +25 points
    - Couverture médiatique indépendante -> +15 points
    - Présence de SIREN / domaine vérifié -> +10 points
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

    # Bonus si SIREN ou domaine résolu
    if incident.siren or incident.domain:
        score += 10
        signals.append("Identifiant d'organisation/domaine résolu (+10)")

    # Bonus pour présence de signaux techniques
    if incident.technical_signals:
        tech_bonus: int = min(len(incident.technical_signals) * 15, 30)
        score += tech_bonus
        signals.append(f"Signaux techniques corrélés (+{tech_bonus})")

    # Sources médias ou déclarations officielles
    media_sources = [s for s in incident.sources if s.type in ("media", "official_authority")]
    if media_sources:
        media_bonus: int = min(len(media_sources) * 10, 20)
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
    elif score >= 50 or incident.technical_signals or media_sources:
        status = "corroborated"
    else:
        status = "claimed"

    # Concatène les explications ou indique l'absence de signaux supplémentaires
    explanation: str = "; ".join(signals) if signals else "Aucun signal supplémentaire"
    # Retourne le score, le texte d'explication et le statut
    return score, explanation, status

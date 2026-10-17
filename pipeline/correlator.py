from pipeline.models import Incident, VerificationStatus


def compute_corroboration_score(incident: Incident) -> tuple[int, str, VerificationStatus]:
    """
    Calcule un score de corroboration explicable (0 à 100) ainsi que le statut
    de vérification mis à jour.

    Règles de corrélation et scoring :
    - Démenti explicite par l'organisation -> Statut 'denied', score abaissé
    - Confirmé par l'organisation ou autorités -> Statut 'confirmed', score élevé (+50 à +60)
    - Signaux techniques présents (DDoS, CVE, anomalies BGP, infostealers) -> +25 points
    - Couverture médiatique indépendante -> +15 points
    - Présence de SIREN / domaine vérifié -> +10 points
    """
    score = 0
    signals: list[str] = []

    # Vérification des démentis
    has_denial = any(
        stmt.impact_acknowledged is False or stmt.data_leak_confirmed is False
        for stmt in incident.victim_statements
    )

    has_confirmation = any(
        stmt.impact_acknowledged is True or stmt.data_leak_confirmed is True
        for stmt in incident.victim_statements
    )

    if has_denial and not has_confirmation:
        return 10, "Démenti par l'organisation ou les autorités", "denied"

    # Revendication seule de base
    if incident.attacker_claims:
        score += 20
        signals.append("Revendication attaquant enregistrée (+20)")

    if incident.siren or incident.domain:
        score += 10
        signals.append("Identifiant d'organisation/domaine résolu (+10)")

    if incident.technical_signals:
        tech_bonus = min(len(incident.technical_signals) * 15, 30)
        score += tech_bonus
        signals.append(f"Signaux techniques corrélés (+{tech_bonus})")

    # Sources médias ou déclarations
    media_sources = [s for s in incident.sources if s.type in ("media", "official_authority")]
    if media_sources:
        media_bonus = min(len(media_sources) * 10, 20)
        score += media_bonus
        signals.append(f"Sources médias/officielles recensées (+{media_bonus})")

    if has_confirmation:
        score = max(score + 30, 80)
        signals.append("Confirmation officielle par la victime ou l'autorité (+30)")

    score = min(max(score, 0), 100)

    # Détermination du statut de vérification
    if has_confirmation or score >= 80:
        status: VerificationStatus = "confirmed"
    elif score >= 50 or incident.technical_signals or media_sources:
        status = "corroborated"
    else:
        status = "claimed"

    explanation = "; ".join(signals) if signals else "Aucun signal supplémentaire"
    return score, explanation, status

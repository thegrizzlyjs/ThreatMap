from pipeline.enrichissement.normalisation import compact, libelle_domaine, normalize_entity


def test_normalize_entity_basic() -> None:
    """Vérifie le comportement attendu par le test normalize entity basic."""
    assert normalize_entity("ACME Corp.") == "acme"
    assert normalize_entity("acme-corp.com") == "acme"
    assert normalize_entity("AСME SAS") == "acme"  # Cyrillic 'С'


def test_normalize_entity_legal_forms() -> None:
    """Vérifie le comportement attendu par le test normalize entity legal forms."""
    assert normalize_entity("Société Générale SA") == "societe generale"
    assert normalize_entity("LVMH SAS") == "lvmh"
    assert normalize_entity("Google LLC") == "google"
    assert normalize_entity("Microsoft Corp.") == "microsoft"


def test_normalize_entity_url() -> None:
    """Vérifie le comportement attendu par le test normalize entity url."""
    assert normalize_entity("https://www.apple.com/iphone") == "apple"
    assert normalize_entity("subdomain.example.org") == "example"
    assert normalize_entity("my-company.fr") == "my company"


def test_normalize_entity_diacritics() -> None:
    """Vérifie le comportement attendu par le test normalize entity diacritics."""
    assert normalize_entity("Café") == "cafe"
    assert normalize_entity("Éléphant") == "elephant"


def test_normalize_entity_homoglyphs() -> None:
    # 'а' is Cyrillic small a
    """Vérifie le comportement attendu par le test normalize entity homoglyphs."""
    assert normalize_entity("АCME") == "acme"
    # 'С' is Cyrillic capital Es
    assert normalize_entity("AСME") == "acme"


def test_normalize_entity_empty() -> None:
    """Vérifie le comportement attendu par le test normalize entity empty."""
    assert normalize_entity("") == ""
    assert normalize_entity(None) == ""


def test_compact() -> None:
    """Vérifie le comportement attendu par le test compact."""
    assert compact("ACME Corp.") == "acme"
    assert compact("Société Générale SA") == "societegenerale"


def test_libelle_domaine() -> None:
    """Vérifie le comportement attendu par le test libelle domaine."""
    assert libelle_domaine("www.exemple-industrie.fr") == "exempleindustrie"
    assert libelle_domaine("sub.domain.com") == "domain"
    assert libelle_domaine("google.co.uk") == "google"
    assert libelle_domaine(None) is None


def test_acronyms() -> None:
    # Vérifie que les acronymes métier courts (EDF, SNCF) restent inchangés.
    # Note: they are lowercased by the implementation.
    """Vérifie le comportement attendu par le test acronyms."""
    assert normalize_entity("EDF") == "edf"
    assert normalize_entity("SNCF") == "sncf"


def test_corpus_requirement() -> None:
    # Testing a larger corpus to ensure robustness
    """Vérifie le comportement attendu par le test corpus requirement."""
    corpus = [
        ("ACME Corp.", "acme"),
        ("acme-corp.com", "acme"),
        ("AСME SAS", "acme"),
        ("Société Générale SA", "societe generale"),
        ("LVMH SAS", "lvmh"),
        ("Google LLC", "google"),
        ("Microsoft Corp.", "microsoft"),
        ("https://www.apple.com/iphone", "apple"),
        ("subdomain.example.org", "example"),
        ("my-company.fr", "my company"),
        ("Café", "cafe"),
        ("Éléphant", "elephant"),
        ("EDF", "edf"),
        ("SNCF", "sncf"),
    ]
    for input_val, expected in corpus:
        assert normalize_entity(input_val) == expected

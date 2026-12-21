"""Contrôles structurels sans exécution des modules inspectés."""

import ast
from graphlib import TopologicalSorter
from importlib.util import resolve_name
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]


def test_documentation_python() -> None:
    """Exige une docstring même pour les classes et fonctions privées ou imbriquées."""
    absentes = []
    for dossier in ("pipeline", "tests"):
        for chemin in (RACINE / dossier).rglob("*.py"):
            arbre = ast.parse(chemin.read_text(encoding="utf-8"), filename=str(chemin))
            for noeud in ast.walk(arbre):
                if isinstance(noeud, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                    if not (ast.get_docstring(noeud) or "").strip():
                        absentes.append(f"{chemin.relative_to(RACINE)}:{noeud.lineno} {noeud.name}")
    assert not absentes, "\n".join(absentes)


def test_imports_pipeline_sans_cycle() -> None:
    """Vérifie les imports locaux, relatifs et de typage dans le graphe du pipeline."""
    modules = {
        ".".join(p.relative_to(RACINE).with_suffix("").parts).removesuffix(".__init__"): p
        for p in (RACINE / "pipeline").rglob("*.py")
    }
    graphe = TopologicalSorter[str]()
    for nom, chemin in modules.items():
        paquet = nom if chemin.name == "__init__.py" else nom.rpartition(".")[0]
        imports: set[str] = set()
        for noeud in ast.walk(ast.parse(chemin.read_text(encoding="utf-8"))):
            if isinstance(noeud, ast.Import):
                imports.update(alias.name for alias in noeud.names)
            elif isinstance(noeud, ast.ImportFrom):
                base = resolve_name("." * noeud.level + (noeud.module or ""), paquet)
                for alias in noeud.names:
                    cible = f"{base}.{alias.name}"
                    imports.add(cible if cible in modules else base)
        graphe.add(nom, *imports.intersection(modules))
    graphe.prepare()

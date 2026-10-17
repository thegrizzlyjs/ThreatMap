// Applique le thème avant le premier rendu pour éviter un flash.
(function () {
  var saved = null;
  try { saved = localStorage.getItem("theme"); } catch (e) { /* stockage indisponible */ }
  if (saved === "dark" || saved === "light") {
    document.documentElement.dataset.theme = saved;
  }
})();

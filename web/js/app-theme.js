// Bouton de thème partagé par toutes les pages.
const toggle = document.getElementById("theme-toggle");

function currentTheme() {
  const forced = document.documentElement.dataset.theme;
  if (forced) return forced;
  return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function renderToggle() {
  const dark = currentTheme() === "dark";
  toggle.setAttribute("aria-pressed", String(dark));
  toggle.querySelector(".visually-hidden").textContent = dark
    ? "Activer le thème clair"
    : "Activer le thème sombre";
}

toggle.addEventListener("click", () => {
  const next = currentTheme() === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("theme", next); } catch { /* stockage indisponible */ }
  renderToggle();
  document.dispatchEvent(new CustomEvent("themechange", { detail: next }));
});
renderToggle();

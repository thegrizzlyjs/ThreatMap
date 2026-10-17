import { loadData } from "./data.js";
import { createMap, TERRITORIES } from "./map.js";
import { initFilters } from "./filters.js";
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

// --- Données et carte ---------------------------------------------------

const statusEl = document.getElementById("status");
const freshnessEl = document.getElementById("freshness");
const territory = document.getElementById("territory");
const heatmap = document.getElementById("heatmap");

for (const [key, { label }] of Object.entries(TERRITORIES)) {
  territory.append(new Option(label, key));
}

const view = createMap(document.getElementById("map"));
territory.addEventListener("change", () => view.showTerritory(territory.value));
heatmap.addEventListener("change", () => view.setHeatmap(heatmap.checked));

export const state = { incidents: null, stats: null, view };

try {
  const started = performance.now();
  const { incidents, stats } = await loadData();
  Object.assign(state, { incidents, stats });
  const labels = Object.fromEntries(incidents.features.map((f) => [f.properties.status, f.properties.status_label]));
  await initFilters({
    features: incidents.features, labels, view, filtersRoot: document.getElementById("filters"),
    feedList: document.getElementById("feed"), statusEl,
  });
  freshnessEl.textContent = `Données générées le ${new Date(incidents.generated_at).toLocaleString("fr-FR")}`;
  document.dispatchEvent(new CustomEvent("dataready", { detail: state }));
  window.__mapReadyMs = Math.round(performance.now() - started);
} catch (error) {
  statusEl.textContent = "Données indisponibles pour le moment.";
  console.error(error);
}

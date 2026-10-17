// Chargement des exports statiques produits par `python -m pipeline export`.
export async function loadData(base = "data/") {
  const [incidents, stats] = await Promise.all([
    fetchJson(`${base}incidents.geojson`),
    fetchJson(`${base}stats.json`),
  ]);
  return { incidents, stats };
}

async function fetchJson(url) {
  const response = await fetch(url, { cache: "no-cache" });
  if (!response.ok) throw new Error(`${url} : HTTP ${response.status}`);
  return response.json();
}

export const STATUS_ORDER = ["claimed", "corroborated", "confirmed", "denied"];

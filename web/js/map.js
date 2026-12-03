// Carte MapLibre sans fond tiers : contours des départements, points, clusters et densité.
import * as maplibregl from "../vendor/maplibre-gl/maplibre-gl.mjs";

export const TERRITORIES = {
  metropole: { label: "Métropole", bounds: [[-5.3, 41.3], [9.7, 51.2]] },
  guadeloupe: { label: "Guadeloupe", bounds: [[-61.9, 15.8], [-61.0, 16.6]] },
  martinique: { label: "Martinique", bounds: [[-61.3, 14.35], [-60.8, 14.9]] },
  guyane: { label: "Guyane", bounds: [[-54.7, 2.1], [-51.5, 5.9]] },
  reunion: { label: "La Réunion", bounds: [[55.2, -21.4], [55.9, -20.85]] },
  mayotte: { label: "Mayotte", bounds: [[44.9, -13.05], [45.35, -12.6]] },
};

function css(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function palette() {
  return {
    bg: css("--bg"), surface: css("--surface"), border: css("--border"), text: css("--text"),
    accent: css("--accent"), claimed: css("--claimed"), corroborated: css("--corroborated"),
    confirmed: css("--confirmed"), denied: css("--denied"),
  };
}

function statusColor(c) {
  return ["match", ["get", "status"], "claimed", c.claimed, "corroborated", c.corroborated,
    "confirmed", c.confirmed, "denied", c.denied, c.text];
}

function buildStyle(c) {
  return {
    version: 8,
    sources: {
      departements: { type: "geojson", data: "geo/departements.geojson", promoteId: "code",
        attribution: "Contours : Etalab, © contributeurs OpenStreetMap (ODbL)" },
      incidents: { type: "geojson", data: { type: "FeatureCollection", features: [] },
        cluster: true, clusterRadius: 40, clusterMaxZoom: 9,
        clusterProperties: { heat_weight: ["+", ["get", "heat_weight"]] } },
    },
    layers: [
      { id: "background", type: "background", paint: { "background-color": c.bg } },
      { id: "dept-fill", type: "fill", source: "departements", paint: {
        "fill-color": ["interpolate", ["linear"], ["coalesce", ["feature-state", "ratio"], 0],
          0, c.surface, 1, c.accent],
        "fill-opacity": ["case", [">", ["coalesce", ["feature-state", "ratio"], 0], 0], 0.45, 1],
      } },
      { id: "dept-line", type: "line", source: "departements",
        paint: { "line-color": c.border, "line-width": 0.8 } },
      { id: "heat", type: "heatmap", source: "incidents", layout: { visibility: "none" }, paint: {
        "heatmap-weight": ["get", "heat_weight"],
        "heatmap-intensity": ["interpolate", ["linear"], ["zoom"], 4, 0.6, 9, 2],
        "heatmap-radius": ["interpolate", ["linear"], ["zoom"], 4, 18, 9, 40],
        "heatmap-opacity": 0.75,
      } },
      { id: "clusters", type: "circle", source: "incidents", filter: ["has", "point_count"],
        paint: {
          "circle-color": c.claimed, "circle-opacity": 0.8,
          "circle-stroke-color": c.surface, "circle-stroke-width": 2,
          "circle-radius": ["step", ["get", "point_count"], 12, 10, 16, 50, 22, 200, 30],
        } },
      { id: "points", type: "circle", source: "incidents", filter: ["!", ["has", "point_count"]],
        paint: {
          "circle-color": statusColor(c), "circle-radius": 6,
          "circle-stroke-color": c.surface, "circle-stroke-width": 1.5,
        } },
    ],
  };
}

function popupContent(p) {
  // Les données collectées ne sont jamais injectées en HTML : textContent uniquement.
  const root = document.createElement("div");
  root.className = "popup";
  const title = document.createElement("strong");
  title.textContent = p.organization;
  const claim = document.createElement("p");
  claim.textContent = `${p.claim_label} · ${p.first_claim_date}`;
  const badge = document.createElement("span");
  badge.className = `badge badge-${p.status}`;
  badge.textContent = p.status_label;
  const link = document.createElement("a");
  link.href = `incident.html?id=${encodeURIComponent(p.id)}`;
  link.textContent = "Voir la fiche";
  root.append(title, claim, badge, document.createTextNode(" "), link);
  return root;
}

export function createMap(container, { onSelect } = {}) {
  let colors = palette();
  const map = new maplibregl.Map({
    container, style: buildStyle(colors), bounds: TERRITORIES.metropole.bounds,
    attributionControl: { compact: true }, dragRotate: false, pitchWithRotate: false,
    maxZoom: 11,
  });
  map.touchZoomRotate.disableRotation();
  map.addControl(new maplibregl.NavigationControl({ showCompass: false }), "top-right");
  const ready = new Promise((resolve) => map.once("load", resolve));
  let deptRatios = {};

  map.on("click", "clusters", async (event) => {
    const feature = event.features[0];
    const source = map.getSource("incidents");
    const zoom = await source.getClusterExpansionZoom(feature.properties.cluster_id);
    map.easeTo({ center: feature.geometry.coordinates, zoom });
  });
  map.on("click", "points", (event) => {
    const feature = event.features[0];
    const props = { ...feature.properties };
    new maplibregl.Popup({ maxWidth: "280px" }).setLngLat(feature.geometry.coordinates)
      .setDOMContent(popupContent(props)).addTo(map);
    onSelect?.(props.id);
  });
  for (const layer of ["clusters", "points"]) {
    map.on("mouseenter", layer, () => { map.getCanvas().style.cursor = "pointer"; });
    map.on("mouseleave", layer, () => { map.getCanvas().style.cursor = ""; });
  }

  function applyRatios() {
    for (const [code, ratio] of Object.entries(deptRatios)) {
      map.setFeatureState({ source: "departements", id: code }, { ratio });
    }
  }
  map.on("sourcedata", (event) => {
    if (event.sourceId === "departements" && event.isSourceLoaded) applyRatios();
  });

  document.addEventListener("themechange", () => {
    colors = palette();
    map.setPaintProperty("background", "background-color", colors.bg);
    map.setPaintProperty("dept-fill", "fill-color", ["interpolate", ["linear"],
      ["coalesce", ["feature-state", "ratio"], 0], 0, colors.surface, 1, colors.accent]);
    map.setPaintProperty("dept-line", "line-color", colors.border);
    map.setPaintProperty("clusters", "circle-color", colors.claimed);
    map.setPaintProperty("points", "circle-color", statusColor(colors));
  });

  return {
    map,
    ready,
    async setIncidents(features) {
      await ready;
      const counts = {};
      for (const f of features) {
        const dept = f.properties.department;
        if (dept) counts[dept] = (counts[dept] || 0) + 1;
      }
      const max = Math.max(1, ...Object.values(counts));
      const located = features.filter((f) => f.geometry);
      const weighted = located.map((feature) => ({
        ...feature,
        properties: { ...feature.properties, heat_weight: 1 / max },
      }));
      map.getSource("incidents").setData({ type: "FeatureCollection", features: weighted });
      for (const code of Object.keys(deptRatios)) {
        map.setFeatureState({ source: "departements", id: code }, { ratio: 0 });
      }
      deptRatios = Object.fromEntries(Object.entries(counts).map(([k, v]) => [k, v / max]));
      applyRatios();
      return { located: located.length, max };
    },
    setHeatmap(visible) {
      map.setLayoutProperty("heat", "visibility", visible ? "visible" : "none");
      map.setLayoutProperty("clusters", "visibility", visible ? "none" : "visible");
      map.setLayoutProperty("points", "visibility", visible ? "none" : "visible");
    },
    focus(feature) {
      map.flyTo({ center: feature.geometry.coordinates, zoom: Math.max(map.getZoom(), 10) });
      new maplibregl.Popup({ maxWidth: "280px" }).setLngLat(feature.geometry.coordinates)
        .setDOMContent(popupContent(feature.properties)).addTo(map);
    },
    showTerritory(key) {
      map.fitBounds(TERRITORIES[key].bounds, { padding: 20, duration: 0 });
    },
  };
}

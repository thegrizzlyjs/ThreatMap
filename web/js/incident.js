// Fiche incident : chaque valeur collectée est insérée en texte brut (textContent).
import "./app-theme.js";

const STATUS_EXPLANATIONS = {
  claimed: "Seul le groupe criminel affirme cette attaque. Elle n'est confirmée ni par l'organisation, ni par une autorité, ni par la presse.",
  corroborated: "Des éléments publics indépendants (presse, communiqué) vont dans le sens de la revendication, sans confirmation officielle.",
  confirmed: "L'organisation ou une autorité a confirmé publiquement un incident.",
  denied: "L'organisation a publiquement démenti avoir été victime de cette attaque.",
};
const THREATS = { ransomware: "Rançongiciel" };
const SOURCE_TYPES = { claim: "Revendication", press: "Presse", official: "Communiqué officiel", authority: "Autorité" };

const $ = (id) => document.getElementById(id);

function formatDate(iso) {
  return new Date(`${iso}T00:00:00`).toLocaleDateString("fr-FR", { day: "numeric", month: "long", year: "numeric" });
}

function addFact(list, term, value) {
  const dt = document.createElement("dt");
  dt.textContent = term;
  const dd = document.createElement("dd");
  if (value instanceof Node) dd.append(value); else dd.textContent = value;
  list.append(dt, dd);
}

function externalLink(url, text) {
  const a = document.createElement("a");
  a.href = url;
  a.textContent = text;
  a.rel = "noopener noreferrer nofollow";
  return a;
}

function safeUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
  } catch { return null; }
}

export function render(p, collection) {
  document.title = `${p.organization} — CyberCarte FR`;
  $("i-threat").textContent = THREATS[p.threat_type] || p.threat_type;
  $("i-org").textContent = p.organization;
  $("i-claim").textContent = p.claim_label;
  const badge = $("i-status");
  badge.classList.add(`badge-${p.status}`);
  badge.textContent = p.status_label;
  $("i-warning").textContent = `${collection.disclaimer} ${STATUS_EXPLANATIONS[p.status] || ""}`;

  addFact($("i-dates"), "Première revendication relevée", formatDate(p.first_claim_date));
  const sorted = [...p.sources].sort((a, b) => a.published_at.localeCompare(b.published_at));
  addFact($("i-dates"), "Dernière source", formatDate(sorted.at(-1).published_at));

  const place = $("i-place");
  if (p.siren) {
    const url = `https://annuaire-entreprises.data.gouv.fr/entreprise/${encodeURIComponent(p.siren)}`;
    addFact(place, "SIREN", externalLink(url, p.siren));
  } else {
    addFact(place, "Organisation", "Non rattachée à une entreprise de façon certaine");
  }
  addFact(place, "Commune", p.commune ? `${p.commune} (centre de la commune, pas l'adresse)` : "Non localisé");
  if (p.department) addFact(place, "Département", p.department);
  if (p.sector) addFact(place, "Secteur déclaré par la source", p.sector);
  if (p.naf_section) addFact(place, "Section NAF (Sirene)", p.naf_section);

  const sources = $("i-sources");
  for (const source of sorted) {
    const li = document.createElement("li");
    const url = safeUrl(source.url);
    const label = `${SOURCE_TYPES[source.type] || source.type} · ${source.name}`;
    li.append(url ? externalLink(url, label) : document.createTextNode(label));
    li.append(document.createTextNode(` — ${formatDate(source.published_at)}`));
    sources.append(li);
  }
  $("attribution").textContent = collection.attribution.join(" · ");
  $("incident").hidden = false;
  $("status").textContent = "";
}

async function main() {
  const id = new URLSearchParams(location.search).get("id");
  const status = $("status");
  try {
    const response = await fetch("data/incidents.geojson", { cache: "no-cache" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const collection = await response.json();
    const feature = collection.features.find((f) => f.properties.id === id);
    if (!feature) {
      status.textContent = "Fiche introuvable : l'incident a peut-être été retiré ou fusionné.";
      return;
    }
    render(feature.properties, collection);
  } catch (error) {
    status.textContent = "Données indisponibles pour le moment.";
    console.error(error);
  }
}

main();

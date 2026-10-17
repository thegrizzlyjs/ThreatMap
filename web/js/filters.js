// Filtres, recherche et flux latéral. L'état est reflété dans l'URL pour pouvoir être partagé.
import { STATUS_ORDER } from "./data.js";

const PERIODS = { "30": "30 derniers jours", "90": "90 derniers jours", "365": "12 derniers mois", "": "Toute la période" };
const FEED_LIMIT = 100;

export function normalize(text) {
  return (text || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().trim();
}

export function readState(search = location.search) {
  const params = new URLSearchParams(search);
  const statuses = (params.get("statut") || "").split(",").filter((s) => STATUS_ORDER.includes(s));
  return {
    q: params.get("q") || "",
    statuses,
    group: params.get("groupe") || "",
    dept: params.get("dep") || "",
    period: Object.hasOwn(PERIODS, params.get("periode") ?? "") ? params.get("periode") ?? "" : "",
  };
}

export function writeState(state) {
  const params = new URLSearchParams();
  if (state.q) params.set("q", state.q);
  if (state.statuses.length) params.set("statut", state.statuses.join(","));
  if (state.group) params.set("groupe", state.group);
  if (state.dept) params.set("dep", state.dept);
  if (state.period) params.set("periode", state.period);
  const query = params.toString();
  history.replaceState(null, "", query ? `?${query}` : location.pathname);
}

export function applyFilters(features, state, today = new Date()) {
  const q = normalize(state.q);
  const minDate = state.period
    ? new Date(today.getTime() - Number(state.period) * 86400000).toISOString().slice(0, 10)
    : "";
  return features.filter(({ properties: p }) => {
    if (state.statuses.length && !state.statuses.includes(p.status)) return false;
    if (state.group && p.claimed_by !== state.group) return false;
    if (state.dept && p.department !== state.dept) return false;
    if (minDate && p.first_claim_date < minDate) return false;
    if (q) {
      const haystack = normalize([p.organization, p.claimed_by, p.commune, p.sector].join(" "));
      if (!haystack.includes(q)) return false;
    }
    return true;
  });
}

function option(value, label, selected) {
  const opt = new Option(label, value);
  opt.selected = value === selected;
  return opt;
}

function field(labelText, control) {
  const wrapper = document.createElement("div");
  wrapper.className = "field";
  const label = document.createElement("label");
  label.htmlFor = control.id;
  label.textContent = labelText;
  wrapper.append(label, control);
  return wrapper;
}

function buildForm(root, features, state, labels) {
  const form = document.createElement("form");
  form.className = "filters";
  form.setAttribute("role", "search");
  form.addEventListener("submit", (e) => e.preventDefault());

  const search = Object.assign(document.createElement("input"), {
    id: "f-q", type: "search", value: state.q, placeholder: "Organisation, groupe, commune…",
    autocomplete: "off",
  });
  form.append(field("Rechercher", search));

  const fieldset = document.createElement("fieldset");
  const legend = document.createElement("legend");
  legend.textContent = "Statut";
  fieldset.append(legend);
  for (const status of STATUS_ORDER) {
    const label = document.createElement("label");
    label.className = "check";
    const box = Object.assign(document.createElement("input"), {
      type: "checkbox", name: "statut", value: status, checked: state.statuses.includes(status),
    });
    const dot = document.createElement("span");
    dot.className = `dot dot-${status}`;
    label.append(box, dot, labels[status] || status);
    fieldset.append(label);
  }
  form.append(fieldset);

  const groups = [...new Set(features.map((f) => f.properties.claimed_by).filter(Boolean))].sort();
  const group = Object.assign(document.createElement("select"), { id: "f-groupe" });
  group.append(option("", "Tous les groupes", state.group), ...groups.map((g) => option(g, g, state.group)));
  form.append(field("Groupe revendiquant", group));

  const depts = [...new Set(features.map((f) => f.properties.department).filter(Boolean))]
    .sort((a, b) => a.localeCompare(b, "fr", { numeric: true }));
  const dept = Object.assign(document.createElement("select"), { id: "f-dep" });
  dept.append(option("", "Tous les départements", state.dept), ...depts.map((d) => option(d, d, state.dept)));
  form.append(field("Département", dept));

  const period = Object.assign(document.createElement("select"), { id: "f-periode" });
  period.append(...Object.entries(PERIODS).map(([v, l]) => option(v, l, state.period)));
  form.append(field("Période", period));

  const reset = Object.assign(document.createElement("button"), { type: "reset", textContent: "Réinitialiser" });
  form.append(reset);
  root.replaceChildren(form);

  return () => ({
    q: search.value.trim(),
    statuses: [...form.querySelectorAll("input[name=statut]:checked")].map((b) => b.value),
    group: group.value,
    dept: dept.value,
    period: period.value,
  });
}

function renderFeed(list, features, onPick) {
  const items = [...features]
    .sort((a, b) => b.properties.first_claim_date.localeCompare(a.properties.first_claim_date))
    .slice(0, FEED_LIMIT)
    .map((feature) => {
      const p = feature.properties;
      const li = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "feed-item";
      const title = document.createElement("span");
      title.className = "feed-title";
      title.textContent = p.organization;
      const meta = document.createElement("span");
      meta.className = "feed-meta";
      const place = p.commune ? ` · ${p.commune}` : " · non localisé";
      meta.textContent = `${p.claim_label} · ${p.first_claim_date}${place}`;
      const badge = document.createElement("span");
      badge.className = `badge badge-${p.status}`;
      badge.textContent = p.status_label;
      button.append(title, meta, badge);
      button.addEventListener("click", () => onPick(feature));
      li.append(button);
      return li;
    });
  list.replaceChildren(...items);
}

export function initFilters({ features, labels, view, filtersRoot, feedList, statusEl }) {
  let state = readState();
  const read = buildForm(filtersRoot, features, state, labels);

  async function update() {
    const filtered = applyFilters(features, state);
    const { located } = await view.setIncidents(filtered);
    renderFeed(feedList, filtered, (feature) => {
      if (feature.geometry) view.focus(feature);
      else location.href = `incident.html?id=${encodeURIComponent(feature.properties.id)}`;
    });
    const shown = Math.min(filtered.length, FEED_LIMIT);
    statusEl.textContent = `${filtered.length} incident(s) sur ${features.length}, dont ${located} localisé(s) à la commune.`
      + (filtered.length > FEED_LIMIT ? ` Les ${shown} plus récents sont listés.` : "");
  }

  let timer;
  filtersRoot.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(() => { state = read(); writeState(state); update(); }, 150);
  });
  filtersRoot.addEventListener("reset", () => {
    setTimeout(() => { state = read(); writeState(state); update(); }, 0);
  });
  return update();
}

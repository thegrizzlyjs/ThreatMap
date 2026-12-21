import type {
  GeoJSONSource,
  LngLatBoundsLike,
  Map as MapLibreMap,
  MapGeoJSONFeature,
  MapMouseEvent,
  Popup,
} from 'maplibre-gl';
import 'maplibre-gl/dist/maplibre-gl.css';
import { useEffect, useRef, useState } from 'preact/hooks';
import {
  computeDepartmentSeverityTier,
  getTerritoryViewport,
  MAP_THEME_PALETTES,
  type MapDepartmentsGeoJson,
  type MapIncidentsGeoJson,
  type MapThemePalette,
  TERRITORY_VIEWPORTS,
  type TerritoryId,
} from '@lib/map-config';
import { matchesIncidentFilter } from '@lib/soc-filters';
import {
  $socFilters,
  hydrateSocFiltersFromUrl, territories, zoneFor,
  type SocFilterState,
  updateSocFilters,
} from '@lib/filterStore';
import { useSocFilters } from '@lib/use-soc-filters';
import '@styles/map.css';

export interface InteractiveMapProps {
  readonly totalDepartments: number;
  readonly totalLocated: number;
  readonly generatedAt: string;
}

const ALLOWED_BADGE_MODIFIERS = new Set(['confirmed', 'corroborated', 'claimed', 'denied']);

/** Détermine le thème à utiliser pour les couleurs de la carte. */
function detectEffectiveTheme(): 'dark' | 'light' {
  if (typeof document === 'undefined') {
    return 'dark';
  }
  const root = document.documentElement;
  if (root.classList.contains('theme-light')) {
    return 'light';
  }
  if (root.classList.contains('theme-dark')) {
    return 'dark';
  }
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

/** Dessine le compteur d'incidents d'un groupe de points dans la palette active. */
function createClusterBadgeImage(count: number, palette: MapThemePalette): ImageData {
  const size = 72;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    return new ImageData(size, size);
  }

  const label = count > 999 ? '999+' : String(count);
  const radius = count >= 100 ? 30 : count >= 10 ? 26 : 23;
  const center = size / 2;

  ctx.clearRect(0, 0, size, size);
  ctx.beginPath();
  ctx.arc(center, center, radius, 0, Math.PI * 2);
  ctx.fillStyle = palette.clusterFill;
  ctx.fill();
  ctx.lineWidth = 4;
  ctx.strokeStyle = palette.clusterStroke;
  ctx.stroke();

  ctx.fillStyle = palette.clusterText;
  ctx.font = '700 22px ui-monospace, SFMono-Regular, Menlo, monospace';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText(label, center, center + 1);

  return ctx.getImageData(0, 0, size, size);
}

/** Construit les éléments DOM de la fiche d'un incident pour la carte. */
function buildIncidentPopupNode(props: Record<string, unknown>): HTMLElement {
  const card = document.createElement('div');
  card.className = 'soc-popup-card';

  const rawModifier = String(props['badgeModifier'] ?? 'claimed');
  const safeModifier = ALLOWED_BADGE_MODIFIERS.has(rawModifier) ? rawModifier : 'claimed';

  const badge = document.createElement('span');
  badge.className = `soc-popup-badge soc-popup-badge--${safeModifier}`;
  badge.textContent = String(props['badgeLabel'] ?? 'REVENDICATION NON VÉRIFIÉE');
  card.appendChild(badge);

  const victimLabel = document.createElement('p');
  victimLabel.className = 'soc-popup-label';
  victimLabel.textContent = String(props['victimPrefix'] ?? 'Victime présumée');
  card.appendChild(victimLabel);

  const org = document.createElement('h3');
  org.className = 'soc-popup-org';
  org.textContent = String(props['organization'] ?? 'Organisation non précisée');
  card.appendChild(org);

  const claim = document.createElement('p');
  claim.className = 'soc-popup-claim';
  claim.textContent = String(props['claimAttribution'] ?? 'claimed by source non attribuée');
  card.appendChild(claim);

  const meta = document.createElement('p');
  meta.className = 'soc-popup-meta';
  const parts = [
    String(props['firstClaimDate'] ?? ''),
    String(props['source'] ?? ''),
    props['department'] ? `Dép. ${String(props['department'])}` : '',
    props['commune'] ? String(props['commune']) : '',
    props['nafSection'] ? `NAF ${String(props['nafSection'])}` : '',
  ].filter(Boolean);
  meta.textContent = parts.join(' · ');
  card.appendChild(meta);

  const rawHref = String(props['href'] ?? '');
  if (rawHref.startsWith('/incidents/') && rawHref.endsWith('/')) {
    const link = document.createElement('a');
    link.className = 'soc-popup-link';
    link.href = rawHref;
    link.textContent = 'Ouvrir la fiche incident →';
    card.appendChild(link);
  }

  return card;
}

/** Cadre la carte sur le territoire demandé. */
function applyTerritoryViewport(map: MapLibreMap, territoryId: TerritoryId): void {
  const viewport = getTerritoryViewport(territoryId);
  map.setMaxBounds(null);
  map.setMinZoom(0);
  map.fitBounds(viewport.fitBounds as unknown as LngLatBoundsLike, {
    padding: 18,
    duration: 0,
  });
  // Le cadre minimum doit contenir le territoire entier même dans un panneau très large.
  const frame = map.getBounds();
  const [[west, south], [east, north]] = viewport.maxBounds;
  map.setMinZoom(Math.min(map.getZoom(), viewport.minZoom));
  map.setMaxZoom(viewport.maxZoom);
  map.setMaxBounds([
    [Math.min(frame.getWest(), west), Math.min(frame.getSouth(), south)],
    [Math.max(frame.getEast(), east), Math.max(frame.getNorth(), north)],
  ]);
}

/** Actualise les couleurs des couches de la carte pour le thème actif. */
function applyPaletteToMap(map: MapLibreMap, theme: 'dark' | 'light'): void {
  const palette = MAP_THEME_PALETTES[theme];
  const prefix = `cluster-${theme}-`;

  if (map.getLayer('soc-bg')) {
    map.setPaintProperty('soc-bg', 'background-color', palette.bg);
  }
  if (map.getLayer('departments-fill')) {
    map.setPaintProperty('departments-fill', 'fill-color', [
      'match',
      ['get', 'severityTier'],
      4,
      palette.tier4,
      3,
      palette.tier3,
      2,
      palette.tier2,
      1,
      palette.tier1,
      palette.tier0,
    ]);
  }
  if (map.getLayer('departments-outline')) {
    map.setPaintProperty('departments-outline', 'line-color', palette.outline);
  }
  if (map.getLayer('departments-selected')) {
    map.setPaintProperty('departments-selected', 'line-color', palette.outlineSelected);
  }
  if (map.getLayer('incident-points')) {
    map.setPaintProperty('incident-points', 'circle-color', [
      'match',
      ['get', 'status'],
      'confirmed',
      palette.pointConfirmed,
      'corroborated',
      palette.pointCorroborated,
      'denied',
      palette.pointDenied,
      palette.pointClaimed,
    ]);
    map.setPaintProperty('incident-points', 'circle-stroke-color', palette.pointStroke);
  }
  if (map.getLayer('incident-clusters')) {
    map.setLayoutProperty('incident-clusters', 'icon-image', [
      'concat',
      prefix,
      ['to-string', ['get', 'point_count']],
    ]);
  }
}

/** Affiche la carte des incidents et synchronise ses couches avec les filtres. */
export default function InteractiveMap({
  totalDepartments,
  totalLocated,
  generatedAt,
}: InteractiveMapProps) {
  const filters = useSocFilters();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<MapLibreMap | null>(null);
  const popupRef = useRef<Popup | null>(null);
  const departmentsRef = useRef<MapDepartmentsGeoJson | null>(null);
  const incidentsRef = useRef<MapIncidentsGeoJson | null>(null);
  const lastTerritoryRef = useRef<TerritoryId | null>(null);

  const [mapReady, setMapReady] = useState(false);
  const [mapError, setMapError] = useState<string | null>(null);
  const visibleCount = useRef(totalLocated);
  const [hoverHud, setHoverHud] = useState<string>(
    `${totalDepartments} contours · ${totalLocated} incidents géolocalisés`,
  );

  /** Actualise les sources de la carte en fonction des filtres actifs. */
  const syncFilteredSources = (currentFilters: SocFilterState): void => {
    const map = mapRef.current;
    const baseIncidents = incidentsRef.current;
    const baseDepartments = departmentsRef.current;
    if (!map || !baseIncidents || !baseDepartments) {
      return;
    }

    const filteredFeatures = baseIncidents.features.filter((feature) =>
      matchesIncidentFilter(
        {
          date: feature.properties.firstClaimDate,
          status: feature.properties.status,
          department: feature.properties.department,
          nafSection: feature.properties.nafSection,
          group: feature.properties.claimedBy,
          severity: feature.properties.severity,
          searchBlob: feature.properties.searchBlob,
        },
        currentFilters,
        generatedAt,
      ),
    );

    visibleCount.current = filteredFeatures.length;
    setHoverHud(`${totalDepartments} contours · ${visibleCount.current} incidents géolocalisés`);
    const incidentsSource = map.getSource('incidents') as GeoJSONSource | undefined;
    if (incidentsSource) {
      incidentsSource.setData({
        type: 'FeatureCollection',
        features: filteredFeatures,
      } as unknown as GeoJSON.FeatureCollection);
    }

    const deptCounts = new Map<string, number>();
    for (const feature of filteredFeatures) {
      const code = feature.properties.department;
      if (code) {
        deptCounts.set(code, (deptCounts.get(code) ?? 0) + 1);
      }
    }

    for (const item of baseIncidents.unlocated) {
      if (matchesIncidentFilter(item, currentFilters, generatedAt)) {
        deptCounts.set(item.department, (deptCounts.get(item.department) ?? 0) + 1);
      }
    }

    const hasNarrowingFilter =
      Boolean(currentFilters.q.trim()) ||
      currentFilters.periode !== 'all' ||
      currentFilters.statut !== 'all' ||
      currentFilters.secteur !== 'all' ||
      currentFilters.groupe !== 'all' ||
      currentFilters.severite !== 'all' ||
      currentFilters.dept !== 'all';

    const updatedDepartments: MapDepartmentsGeoJson = {
      type: 'FeatureCollection',
      features: baseDepartments.features.map((dept) => {
        const code = dept.properties.code;
        const count = hasNarrowingFilter
          ? (deptCounts.get(code) ?? 0)
          : dept.properties.baseIncidentCount;
        const summary = hasNarrowingFilter
          ? null
          : {
              status: dept.properties.tensionStatus,
              anomaly_detected: dept.properties.anomalyDetected,
            };

        return {
          ...dept,
          properties: {
            ...dept.properties,
            incidentCount: count,
            severityTier: computeDepartmentSeverityTier(summary, count),
          },
        };
      }),
    };

    const departmentsSource = map.getSource('departments') as GeoJSONSource | undefined;
    if (departmentsSource) {
      departmentsSource.setData(updatedDepartments as unknown as GeoJSON.FeatureCollection);
    }

    if (map.getLayer('departments-selected')) {
      map.setFilter('departments-selected', ['==', ['get', 'code'], currentFilters.dept]);
    }
  };

  useEffect(() => {
    let cancelled = false;
    let mapInstance: MapLibreMap | null = null;
    let observer: MutationObserver | null = null;
    let mediaQuery: MediaQueryList | null = null;
    let handleMediaChange: (() => void) | null = null;

    /** Initialise les couches et les interactions de la carte. */
    const init = async (): Promise<void> => {
      const container = containerRef.current;
      if (!container) {
        return;
      }

      const initialFilters = hydrateSocFiltersFromUrl();
      const initialTerritory = territories[initialFilters.zone];
      lastTerritoryRef.current = initialTerritory;

      try {
        const [rawMapLibre, deptResponse, incResponse] = await Promise.all([
          import('maplibre-gl/dist/maplibre-gl-csp.js'),
          fetch('/map-data/departments.geojson'),
          fetch('/map-data/incidents.geojson'),
        ]);

        const maplibregl = ((rawMapLibre as { default?: unknown }).default ??
          rawMapLibre) as typeof import('maplibre-gl');
        maplibregl.setWorkerUrl('/map-data/maplibre-gl-csp-worker.js');

        if (cancelled) return;

        if (!deptResponse.ok || !incResponse.ok) {
          throw new Error('Chargement des données GeoJSON impossible.');
        }

        const departmentsJson = (await deptResponse.json()) as MapDepartmentsGeoJson;
        const incidentsJson = (await incResponse.json()) as MapIncidentsGeoJson;

        if (cancelled) return;

        departmentsRef.current = departmentsJson;
        incidentsRef.current = incidentsJson;

        const theme = detectEffectiveTheme();
        const palette = MAP_THEME_PALETTES[theme];


        const map = new maplibregl.Map({
          container,
          style: {
            version: 8,
            sources: {},
            layers: [
              {
                id: 'soc-bg',
                type: 'background',
                paint: { 'background-color': palette.bg },
              },
            ],
          },
          attributionControl: false,
          dragRotate: false,
          pitchWithRotate: false,
        });

        mapInstance = map;
        applyTerritoryViewport(map, initialTerritory);
        map.on('resize', () => applyTerritoryViewport(map, territories[$socFilters.get().zone]));
        mapRef.current = map;
        popupRef.current = new maplibregl.Popup({
          closeButton: true,
          closeOnClick: true,
          maxWidth: '320px',
        });

        map.addControl(new maplibregl.NavigationControl({ showCompass: false }), 'top-right');

        map.on('styleimagemissing', (ev) => {
          const id = ev.id;
          const match = /^cluster-(dark|light)-(\d+)$/.exec(id);
          if (!match) return;
          const badgeTheme = match[1] === 'light' ? 'light' : 'dark';
          const count = Number.parseInt(match[2] ?? '0', 10);
          if (!map.hasImage(id)) {
            map.addImage(id, createClusterBadgeImage(count, MAP_THEME_PALETTES[badgeTheme]), {
              pixelRatio: 2,
            });
          }
        });

        map.on('load', () => {
          if (cancelled) return;

          map.addSource('departments', {
            type: 'geojson',
            data: departmentsJson as unknown as GeoJSON.FeatureCollection,
          });

          map.addSource('incidents', {
            type: 'geojson',
            data: incidentsJson as unknown as GeoJSON.FeatureCollection,
            cluster: true,
            clusterMaxZoom: 11,
            clusterRadius: 44,
          });

          map.addLayer({
            id: 'departments-fill',
            type: 'fill',
            source: 'departments',
            paint: {
              'fill-color': [
                'match',
                ['get', 'severityTier'],
                4,
                palette.tier4,
                3,
                palette.tier3,
                2,
                palette.tier2,
                1,
                palette.tier1,
                palette.tier0,
              ],
              'fill-opacity': 0.88,
            },
          });

          map.addLayer({
            id: 'departments-outline',
            type: 'line',
            source: 'departments',
            paint: {
              'line-color': palette.outline,
              'line-width': 1,
            },
          });

          map.addLayer({
            id: 'departments-selected',
            type: 'line',
            source: 'departments',
            filter: ['==', ['get', 'code'], initialFilters.dept],
            paint: {
              'line-color': palette.outlineSelected,
              'line-width': 2.5,
            },
          });

          map.addLayer({
            id: 'incident-clusters',
            type: 'symbol',
            source: 'incidents',
            filter: ['has', 'point_count'],
            layout: {
              'icon-image': [
                'concat',
                `cluster-${theme}-`,
                ['to-string', ['get', 'point_count']],
              ],
              'icon-allow-overlap': true,
              'icon-ignore-placement': true,
            },
          });

          map.addLayer({
            id: 'incident-points',
            type: 'circle',
            source: 'incidents',
            filter: ['!', ['has', 'point_count']],
            paint: {
              'circle-radius': ['interpolate', ['linear'], ['zoom'], 4, 5.5, 10, 8.5],
              'circle-color': [
                'match',
                ['get', 'status'],
                'confirmed',
                palette.pointConfirmed,
                'corroborated',
                palette.pointCorroborated,
                'denied',
                palette.pointDenied,
                palette.pointClaimed,
              ],
              'circle-stroke-width': 1.5,
              'circle-stroke-color': palette.pointStroke,
            },
          });

          map.on('click', 'incident-clusters', async (event: MapMouseEvent & { features?: MapGeoJSONFeature[] }) => {
            const feature = event.features?.[0];
            if (!feature || feature.geometry.type !== 'Point') return;
            const clusterId = Number(feature.properties?.['cluster_id']);
            const source = map.getSource('incidents') as GeoJSONSource | undefined;
            if (!source || Number.isNaN(clusterId)) return;

            try {
              const zoom = await source.getClusterExpansionZoom(clusterId);
              map.easeTo({
                center: feature.geometry.coordinates as [number, number],
                zoom: Math.min(zoom, map.getMaxZoom()),
                duration: 280,
              });
            } catch {
              // Ignore les erreurs transitoires si le cluster change pendant l'animation
            }
          });

          map.on('click', 'incident-points', (event: MapMouseEvent & { features?: MapGeoJSONFeature[] }) => {
            const feature = event.features?.[0];
            if (!feature || feature.geometry.type !== 'Point' || !popupRef.current) return;

            const coordinates = [...(feature.geometry.coordinates as [number, number])] as [
              number,
              number,
            ];
            const popupNode = buildIncidentPopupNode(feature.properties ?? {});
            popupRef.current.setLngLat(coordinates).setDOMContent(popupNode).addTo(map);
          });

          map.on('click', 'departments-fill', (event: MapMouseEvent & { features?: MapGeoJSONFeature[] }) => {
            const hitPoints = map.queryRenderedFeatures(event.point, {
              layers: ['incident-points', 'incident-clusters'],
            });
            if (hitPoints.length > 0) return;

            const deptFeature = event.features?.[0];
            const code = String(deptFeature?.properties?.['code'] ?? '');
            if (!code) return;

            const current = $socFilters.get();
            updateSocFilters({ dept: current.dept === code ? 'all' : code });
          });

          map.on('mousemove', 'departments-fill', (event: MapMouseEvent & { features?: MapGeoJSONFeature[] }) => {
            const feat = event.features?.[0];
            if (!feat) return;
            const nom = String(feat.properties?.['nom'] ?? '');
            const code = String(feat.properties?.['code'] ?? '');
            const count = Number(feat.properties?.['incidentCount'] ?? 0);
            const tensionStatus = String(feat.properties?.['tensionStatus'] ?? 'normal');
            setHoverHud(`${nom} (${code}) · ${count} incident(s) · tension ${tensionStatus}`);
          });

          map.on('mouseleave', 'departments-fill', () => {
            setHoverHud(`${totalDepartments} contours · ${visibleCount.current} incidents géolocalisés`);
          });

          for (const layerId of ['incident-clusters', 'incident-points', 'departments-fill']) {
            map.on('mouseenter', layerId, () => {
              map.getCanvas().style.cursor = 'pointer';
            });
            map.on('mouseleave', layerId, () => {
              map.getCanvas().style.cursor = '';
            });
          }

          syncFilteredSources($socFilters.get());
          setMapReady(true);
        });

        observer = new MutationObserver(() => {
          applyPaletteToMap(map, detectEffectiveTheme());
        });
        observer.observe(document.documentElement, {
          attributes: true,
          attributeFilter: ['class'],
        });

        mediaQuery = window.matchMedia('(prefers-color-scheme: light)');
        handleMediaChange = (): void => {
          applyPaletteToMap(map, detectEffectiveTheme());
        };
        mediaQuery.addEventListener('change', handleMediaChange);
      } catch (error) {
        if (!cancelled) {
          const msg = error instanceof Error ? error.message : String(error);
          setMapError(`Rendu cartographique indisponible (${msg}). Les filtres et fiches restent actifs.`);
        }
      }
    };

    void init();

    return () => {
      cancelled = true;
      observer?.disconnect();
      if (mediaQuery && handleMediaChange) {
        mediaQuery.removeEventListener('change', handleMediaChange);
      }
      popupRef.current?.remove();
      mapInstance?.remove();
      mapRef.current = null;
    };
  }, [totalDepartments, totalLocated, generatedAt]);

  useEffect(() => {
    if (!mapReady || !mapRef.current) {
      return;
    }
    popupRef.current?.remove();
    syncFilteredSources(filters);

    if (lastTerritoryRef.current !== territories[filters.zone]) {
      lastTerritoryRef.current = territories[filters.zone];
      popupRef.current?.remove();
      applyTerritoryViewport(mapRef.current, territories[filters.zone]);
    }
  }, [filters, mapReady]);

  /** Recentre la carte sur la zone sélectionnée. */
  const handleTerritoryJump = (territoryId: TerritoryId): void => {
    const targetViewport = getTerritoryViewport(territoryId);
    const current = $socFilters.get();

    const shouldClearDrom =
      territoryId === 'metro' &&
      current.dept !== 'all' &&
      ['971', '972', '973', '974', '976'].includes(current.dept);

    const nextDept =
      targetViewport.departmentCode ?? (shouldClearDrom ? 'all' : current.dept);

    updateSocFilters({
      zone: zoneFor(territoryId),
      dept: nextDept,
    });

    if (mapRef.current && lastTerritoryRef.current === territoryId) {
      applyTerritoryViewport(mapRef.current, territoryId);
    }
  };

  return (
    <div class="soc-map-island" data-map-ready={mapReady ? 'true' : 'false'}>
      <div class="soc-map-toolbar" role="toolbar" aria-label="Raccourcis territoriaux DROM et Métropole">
        <div class="soc-territory-group">

          {TERRITORY_VIEWPORTS.map((territory) => (
            <button
              key={territory.id}
              type="button"
              class="soc-territory-btn"
              data-territory-btn={territory.id}
              aria-pressed={territories[filters.zone] === territory.id ? 'true' : 'false'}
              title={territory.label}
              onClick={() => handleTerritoryJump(territory.id)}
            >
              {territory.shortLabel}
            </button>
          ))}
        </div>

      </div>

      <div class="soc-map-canvas-wrap">
        <div
          ref={containerRef}
          class="soc-map-canvas"
          role="region"
          aria-label="Carte choroplèthe interactive des incidents cyber en France et DROM"
        />
        <div class="soc-map-hud" aria-live="polite">
          {hoverHud}
        </div>
        {mapError && (
          <div class="soc-map-fallback" role="status">
            <strong>Carte WebGL indisponible</strong>
            <p>{mapError}</p>
          </div>
        )}
      </div>

      <div class="soc-map-legend" aria-label="Légende cartographique">
        <div class="soc-legend-items">
          <span class="soc-legend-item">
            <span class="soc-legend-dot soc-legend-dot--claimed" aria-hidden="true" />
            Revendiqué (non confirmé)
          </span>
          <span class="soc-legend-item">
            <span class="soc-legend-dot soc-legend-dot--corroborated" aria-hidden="true" />
            Corroboré
          </span>
          <span class="soc-legend-item">
            <span class="soc-legend-dot soc-legend-dot--confirmed" aria-hidden="true" />
            Confirmé ANSSI / CERT
          </span>
          <span class="soc-legend-item">
            <span class="soc-legend-dot soc-legend-dot--denied" aria-hidden="true" />
            Démenti
          </span>
        </div>
        <span class="soc-map-status-note">Centroïdes communaux · Contours Etalab (ODbL)</span>
      </div>
    </div>
  );
}

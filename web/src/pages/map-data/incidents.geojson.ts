import type { APIRoute } from 'astro';
import { incidentEntriesForBuild } from '@lib/collections';
import { getEntry } from 'astro:content';
import { buildMapIncidentsGeoJson } from '@lib/map-data';

export const GET: APIRoute = async () => {
  const incidentEntries = await incidentEntriesForBuild();
  const statsEntry = await getEntry('stats', 'current');
  if (!statsEntry) throw new Error("Statistiques manquantes");
  const geojson = buildMapIncidentsGeoJson(
    incidentEntries.map((entry) => entry.data),
    statsEntry.data,
  );

  return new Response(JSON.stringify(geojson), {
    status: 200,
    headers: { 'Content-Type': 'application/geo+json; charset=utf-8' },
  });
};

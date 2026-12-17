import type { APIRoute } from 'astro';
import { getCollection, getEntry } from 'astro:content';
import { buildMapIncidentsGeoJson } from '@lib/map-data';

export const GET: APIRoute = async () => {
  const incidentEntries = await getCollection('incidents');
  const statsEntry = await getEntry('stats', 'current');
  const geojson = buildMapIncidentsGeoJson(
    incidentEntries.map((entry) => entry.data),
    statsEntry?.data,
  );

  return new Response(JSON.stringify(geojson), {
    status: 200,
    headers: { 'Content-Type': 'application/geo+json; charset=utf-8' },
  });
};

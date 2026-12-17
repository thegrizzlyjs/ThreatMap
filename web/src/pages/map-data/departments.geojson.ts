import type { APIRoute } from 'astro';
import { getCollection, getEntry } from 'astro:content';
import { buildEnrichedDepartmentsGeoJson } from '@lib/map-data';

export const GET: APIRoute = async () => {
  const statsEntry = await getEntry('stats', 'current');
  const departmentEntries = await getCollection('departments');

  if (!statsEntry) {
    return new Response(JSON.stringify({ error: 'stats introuvables' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    });
  }

  const geojson = buildEnrichedDepartmentsGeoJson(
    departmentEntries.map((entry) => entry.data),
    statsEntry.data,
  );

  return new Response(JSON.stringify(geojson), {
    status: 200,
    headers: { 'Content-Type': 'application/geo+json; charset=utf-8' },
  });
};

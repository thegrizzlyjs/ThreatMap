import type { APIRoute } from 'astro';
import { incidentEntriesForBuild } from '@lib/collections';
import { getEntry } from 'astro:content';
import { loadGovernedSources } from '@lib/sources';
import {
  buildCompactVectorIncidents,
  buildStaticVectorContext,
  type VectorsDataPayload,
} from '@lib/vectors';

export const GET: APIRoute = async () => {
  const statsEntry = await getEntry('stats', 'current');
  const feedEntry = await getEntry('feed', 'current');
  const incidentEntries = await incidentEntriesForBuild();

  if (!statsEntry || !feedEntry) {
    return new Response(JSON.stringify({ error: 'collections indisponibles' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    });
  }

  const { sources } = loadGovernedSources();
  const payload: VectorsDataPayload = {
    staticContext: buildStaticVectorContext(statsEntry.data, feedEntry.data, sources),
    incidents: buildCompactVectorIncidents(
      incidentEntries.map((entry) => entry.data),
      statsEntry.data,
    ),
  };

  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
};

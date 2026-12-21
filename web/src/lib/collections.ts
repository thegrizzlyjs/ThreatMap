import { getEntry, getCollection } from 'astro:content';

/** Une collecte réussie peut ne comporter aucune revendication. */
export async function incidentEntriesForBuild() {
  const stats = await getEntry('stats', 'current');
  if (!stats) throw new Error('Statistiques manquantes');
  if (!stats.data.incidents_total) return [];
  const entries = await getCollection('incidents');
  if (entries.length !== stats.data.incidents_total)
    throw new Error('Collection incidents incomplète');
  return entries;
}

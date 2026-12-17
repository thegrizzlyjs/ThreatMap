import { defineCollection } from 'astro:content';
import {
  loadDepartmentsGeoJson,
  loadFeed,
  loadIncidentsCollection,
  loadStats,
} from './lib/pipeline-data';
import {
  DepartmentBoundaryFeatureSchema,
  FeedSchema,
  IncidentFeatureSchema,
  StatsSchema,
} from './lib/schemas';

const incidents = defineCollection({
  schema: IncidentFeatureSchema,
  loader: {
    name: 'threatmap-incidents-loader',
    load: async ({ store, parseData }) => {
      store.clear();
      const collection = loadIncidentsCollection();
      for (const feature of collection.features) {
        const data = await parseData({
          id: feature.id,
          data: feature,
        });
        store.set({ id: feature.id, data });
      }
    },
  },
});

const stats = defineCollection({
  schema: StatsSchema,
  loader: {
    name: 'threatmap-stats-loader',
    load: async ({ store, parseData }) => {
      store.clear();
      const currentStats = loadStats();
      const data = await parseData({
        id: 'current',
        data: currentStats,
      });
      store.set({ id: 'current', data });
    },
  },
});

const feed = defineCollection({
  schema: FeedSchema,
  loader: {
    name: 'threatmap-feed-loader',
    load: async ({ store, parseData }) => {
      store.clear();
      const currentFeed = loadFeed();
      const data = await parseData({
        id: 'current',
        data: currentFeed,
      });
      store.set({ id: 'current', data });
    },
  },
});

const departments = defineCollection({
  schema: DepartmentBoundaryFeatureSchema,
  loader: {
    name: 'threatmap-departments-loader',
    load: async ({ store, parseData }) => {
      store.clear();
      const boundaries = loadDepartmentsGeoJson();
      for (const feature of boundaries.features) {
        const id = feature.properties.code;
        const data = await parseData({
          id,
          data: feature,
        });
        store.set({ id, data });
      }
    },
  },
});

export const collections = {
  incidents,
  stats,
  feed,
  departments,
};

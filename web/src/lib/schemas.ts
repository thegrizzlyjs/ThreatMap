import { z } from 'zod';
import {
  formatClaimAttribution,
  getVerificationMeta,
  type VerificationMeta,
  type VerificationStatus,
} from './verification';

export {
  formatClaimAttribution,
  getVerificationMeta,
  type VerificationMeta,
  type VerificationStatus,
};

/**
 * Schémas Zod stricts alignés sur ``schemas/*.schema.json`` et ``web/geo/departements.geojson``.
 * Garantit l'étanchéité de typage et de conformité entre le pipeline Python et Astro.
 */

export const VerificationStatusSchema: z.ZodType<VerificationStatus> = z.enum([
  'claimed',
  'corroborated',
  'confirmed',
  'denied',
]);

export const LocationPrecisionSchema = z.enum(['L1', 'L2', 'L3', 'L4']);

export type LocationPrecision = z.infer<typeof LocationPrecisionSchema>;

export const SourceExportSchema = z
  .object({
    name: z.string(),
    type: z.string(),
    url: z.url().min(1).max(2083),
    published_at: z.string(),
  })
  .strict();

export type SourceExport = z.infer<typeof SourceExportSchema>;

export const IncidentPropertiesSchema = z
  .object({
    id: z.string(),
    organization: z.string(),
    claimed_by: z.string().nullable(),
    claim_label: z.string(),
    threat_type: z.string(),
    status: VerificationStatusSchema,
    status_label: z.string(),
    first_claim_date: z.string(),
    sector: z.string().nullable(),
    naf_section: z.string().nullable(),
    siren: z.string().nullable(),
    commune: z.string().nullable(),
    department: z.string().nullable(),
    location_precision: LocationPrecisionSchema.nullable(),
    sources: z.array(SourceExportSchema).min(1),
  })
  .strict();

export type IncidentProperties = z.infer<typeof IncidentPropertiesSchema>;

export const PointGeometrySchema = z
  .object({
    type: z.literal('Point'),
    coordinates: z.tuple([z.number(), z.number()]),
  })
  .strict();

export type PointGeometry = z.infer<typeof PointGeometrySchema>;

export const IncidentFeatureSchema = z
  .object({
    type: z.literal('Feature'),
    id: z.string(),
    geometry: PointGeometrySchema.nullable(),
    properties: IncidentPropertiesSchema,
  })
  .strict();

export type IncidentFeature = z.infer<typeof IncidentFeatureSchema>;

export const IncidentsCollectionSchema = z
  .object({
    type: z.literal('FeatureCollection'),
    generated_at: z.string(),
    disclaimer: z.string(),
    attribution: z.array(z.string()),
    features: z.array(IncidentFeatureSchema),
  })
  .strict();

export type IncidentsCollection = z.infer<typeof IncidentsCollectionSchema>;

export const DepartmentSummarySchema = z
  .object({
    index: z.number().min(0),
    status: z.enum(['normal', 'warning', 'critical']),
    active_incidents_count: z.number().int().min(0),
    trend_percentage: z.number(),
    anomaly_score: z.number(),
    anomaly_detected: z.boolean(),
  })
  .strict();

export type DepartmentSummary = z.infer<typeof DepartmentSummarySchema>;

export const ThreatActorSchema = z
  .object({
    actor: z.string(),
    attacks_7d: z.number().int().min(0),
    attacks_30d: z.number().int().min(0),
    trend: z.enum(['increasing', 'decreasing', 'stable']),
    rank_change_7d: z.number().int().nullable(),
    rank_change_30d: z.number().int().nullable(),
    volume_change_7d_percentage: z.number().nullable(),
    volume_change_30d_percentage: z.number().nullable(),
  })
  .strict();

export type ThreatActor = z.infer<typeof ThreatActorSchema>;

export const CriticalAlertSchema = z
  .object({
    id: z.string(),
    severity: z.literal('CRITICAL'),
    department: z.string(),
    sector: z.string(),
    summary: z.string(),
    correlated_cve: z.array(z.string()),
  })
  .strict();

export type CriticalAlert = z.infer<typeof CriticalAlertSchema>;

export const SourceFreshnessSchema = z
  .object({
    source: z.string(),
    last_success: z.string().nullable(),
    last_status: z.string().nullable(),
  })
  .strict();

export type SourceFreshness = z.infer<typeof SourceFreshnessSchema>;

export const StatsSchema = z
  .object({
    generated_at: z.string(),
    incidents_total: z.number().int(),
    incidents_located: z.number().int(),
    by_status: z.record(z.string(), z.number().int()),
    by_department: z.record(z.string(), z.number().int()),
    by_month: z.record(z.string(), z.number().int()),
    by_group: z.record(z.string(), z.number().int()),
    by_sector: z.record(z.string(), z.number().int()),
    departments_summary: z.record(z.string(), DepartmentSummarySchema),
    top_threat_actors: z.array(ThreatActorSchema),
    critical_alerts: z.array(CriticalAlertSchema),
    vulnerabilities_total: z.number().int(),
    advisories_total: z.number().int(),
    sources: z.array(SourceFreshnessSchema),
  })
  .strict();

export type Stats = z.infer<typeof StatsSchema>;

export const VulnerabilitySchema = z
  .object({
    cve_id: z.string().regex(/^CVE-\d{4}-\d{4,}$/),
    vendor_project: z.string(),
    product: z.string(),
    name: z.string(),
    short_description: z.string(),
    required_action: z.string(),
    date_added: z.string(),
    due_date: z.string().nullable().default(null),
    known_ransomware_use: z.boolean(),
    cwes: z.array(z.string()).default([]),
    source_name: z.string(),
    source_url: z.url().min(1).max(2083),
  })
  .strict();

export type Vulnerability = z.infer<typeof VulnerabilitySchema>;

export const SecurityAdvisorySchema = z
  .object({
    source_name: z.string(),
    kind: z.string(),
    title: z.string().max(300),
    url: z.url().min(1).max(2083),
    published_at: z.string(),
    excerpt: z.string().max(300),
    cves: z.array(z.string()).default([]),
  })
  .strict();

export type SecurityAdvisory = z.infer<typeof SecurityAdvisorySchema>;

export const FeedSchema = z
  .object({
    generated_at: z.string(),
    disclaimer: z.string(),
    attribution: z.array(z.string()),
    incidents: z.array(IncidentPropertiesSchema),
    vulnerabilities: z.array(VulnerabilitySchema),
    advisories: z.array(SecurityAdvisorySchema),
  })
  .strict();

export type Feed = z.infer<typeof FeedSchema>;

const CoordinatePairSchema = z.array(z.number()).min(2);

export const PolygonGeometrySchema = z
  .object({
    type: z.literal('Polygon'),
    coordinates: z.array(z.array(CoordinatePairSchema)),
  })
  .strict();

export const MultiPolygonGeometrySchema = z
  .object({
    type: z.literal('MultiPolygon'),
    coordinates: z.array(z.array(z.array(CoordinatePairSchema))),
  })
  .strict();

export const DepartmentBoundaryFeatureSchema = z
  .object({
    type: z.literal('Feature'),
    properties: z
      .object({
        code: z.string().min(2),
        nom: z.string().min(1),
      })
      .strict(),
    geometry: z.union([PolygonGeometrySchema, MultiPolygonGeometrySchema]),
  })
  .strict();

export type DepartmentBoundaryFeature = z.infer<typeof DepartmentBoundaryFeatureSchema>;

export const DepartmentsGeoJsonSchema = z
  .object({
    type: z.literal('FeatureCollection'),
    attribution: z.string().optional(),
    features: z.array(DepartmentBoundaryFeatureSchema),
  })
  .strict();

export type DepartmentsGeoJson = z.infer<typeof DepartmentsGeoJsonSchema>;

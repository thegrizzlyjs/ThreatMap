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

const PublicUrlSchema = z
  .url({ protocol: /^https?$/ })
  .max(2083)
  .refine((value) => {
    const url = new URL(value);
    return !url.username && !url.password && !url.hostname.endsWith('.onion');
  });

export const SourceExportSchema = z
  .object({
    name: z.string(),
    type: z.string(),
    url: PublicUrlSchema,
    published_at: z.iso.date(),
  })
  .strict();

export type SourceExport = z.infer<typeof SourceExportSchema>;

export const IncidentPropertiesSchema = z
  .object({
    id: z.string().min(1),
    organization: z.string().trim().min(1),
    claimed_by: z.string().nullable(),
    claim_label: z.string().startsWith('claimed by '),
    threat_type: z.string(),
    status: VerificationStatusSchema,
    status_label: z.string(),
    first_claim_date: z.iso.date(),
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
    coordinates: z.tuple([z.number().min(-180).max(180), z.number().min(-90).max(90)]),
  })
  .strict();

export type PointGeometry = z.infer<typeof PointGeometrySchema>;

export const IncidentFeatureSchema = z
  .object({
    type: z.literal('Feature'),
    id: z.string().min(1),
    geometry: PointGeometrySchema.nullable(),
    properties: IncidentPropertiesSchema,
  })
  .strict();

export type IncidentFeature = z.infer<typeof IncidentFeatureSchema>;

export const IncidentsCollectionSchema = z
  .object({
    type: z.literal('FeatureCollection'),
    generated_at: z.iso.datetime({ offset: true }),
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
    id: z.string().min(1),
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
    last_success: z.iso.datetime({ offset: true }).nullable(),
    last_status: z.enum(['running', 'success', 'failed', 'skipped']).nullable(),
  })
  .strict();

export type SourceFreshness = z.infer<typeof SourceFreshnessSchema>;

export const StatsSchema = z
  .object({
    generated_at: z.iso.datetime({ offset: true }),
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
    national_claims: z.strictObject({
      month: z.string().regex(/^[0-9]{4}-(0[1-9]|1[0-2])$/),
      count: z.number().int().nonnegative(),
    }).nullable().default(null),
    bulletin_totals: z.record(z.string(), z.number().int().nonnegative()),
    cert_kev_cves: z.array(z.string().regex(/^CVE-\d{4}-\d{4,}$/)),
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
    date_added: z.iso.date(),
    due_date: z.iso.date().nullable().default(null),
    known_ransomware_use: z.boolean(),
    cwes: z.array(z.string()).default([]),
    source_name: z.string(),
    source_url: PublicUrlSchema,
  })
  .strict();

export type Vulnerability = z.infer<typeof VulnerabilitySchema>;

export const SecurityAdvisorySchema = z
  .object({
    source_name: z.string(),
    kind: z.string(),
    title: z.string().max(300),
    url: PublicUrlSchema,
    published_at: z.iso.date(),
    excerpt: z.string().max(300),
    cves: z.array(z.string()).default([]),
  })
  .strict();

export type SecurityAdvisory = z.infer<typeof SecurityAdvisorySchema>;

export const FeedSchema = z
  .object({
    generated_at: z.iso.datetime({ offset: true }),
    disclaimer: z.string(),
    attribution: z.array(z.string()),
    incidents: z.array(IncidentPropertiesSchema),
    vulnerabilities: z.array(VulnerabilitySchema),
    advisories: z.array(SecurityAdvisorySchema),
    bulletins: z.array(z.strictObject({
      source: z.enum(['EUVD ENISA', 'CERT-EU Advisories', 'NVD CVE API', 'MISP CIRCL OSINT', 'MISP CERT-FR TLP:CLEAR']),
      id: z.string().regex(/^(?:(?:EUVD|CVE|CERT-EU)-[0-9]{4}-[0-9]{1,10}|[0-9]{4}-[0-9]{2}-[0-9]{2})$/),
      published_at: z.iso.date(),
      url: PublicUrlSchema.refine(value => value.startsWith('https://')),
      count: z.number().int().positive(),
      cves: z.array(z.string().regex(/^CVE-[0-9]{4}-[0-9]{4,10}$/)),
      cvss: z.number().min(0).max(10).nullable(),
    })),
  })
  .strict();

export type Feed = z.infer<typeof FeedSchema>;

const CoordinatePairSchema = PointGeometrySchema.shape.coordinates;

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
    generated_at: z.iso.datetime({ offset: true }),
    attribution: z.string().min(1),
    features: z.array(DepartmentBoundaryFeatureSchema),
  })
  .strict();

export type DepartmentsGeoJson = z.infer<typeof DepartmentsGeoJsonSchema>;

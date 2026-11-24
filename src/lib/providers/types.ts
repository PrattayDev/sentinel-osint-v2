export type TargetType =
  | "email"
  | "domain"
  | "ip"
  | "url"
  | "username"
  | "phone"
  | "hash"
  | "organization"
  | "file";

export type ProviderStatus =
  | "available"
  | "not_configured"
  | "running"
  | "completed"
  | "partial"
  | "rate_limited"
  | "failed"
  | "unsupported";

export type ConfidenceLevel = "confirmed" | "high" | "medium" | "low" | "unverified";

export type SensitivityLevel = "public" | "sensitive_redacted" | "restricted";

export type SeverityLevel = "info" | "low" | "medium" | "high" | "critical";

export type GraphEntityType =
  | "domain"
  | "ip"
  | "asn"
  | "url"
  | "public_profile"
  | "organization"
  | "email"
  | "phone"
  | "file_hash"
  | "certificate"
  | "evidence_source";

export interface SourceCitation {
  key: string;
  providerId: string;
  sourceName: string;
  sourceUrl?: string;
  sourceType: "api_response" | "dns_record" | "rdap_record" | "tls_handshake" | "http_inspection" | "ct_log" | "archive_snapshot" | "local_analysis";
  queriedAt: string;
  observedAt: string;
  citationLabel: string;
  contentHash?: string;
}

export interface NormalizedFinding {
  providerId: string;
  module:
    | "identity"
    | "domain"
    | "network"
    | "web"
    | "social"
    | "threat"
    | "media"
    | "organization"
    | "search";
  featureCode: string; // e.g., DOM-02, ID-01, NET-03
  category: string;
  title: string;
  summary: string;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  sensitivity: SensitivityLevel;
  redactedData?: Record<string, unknown>;
  attributes: Record<string, unknown>;
  sourceKey?: string;
  observedAt: string;
  queriedAt: string;
  dedupKey: string;
}

export interface ExtractedEntity {
  entityType: GraphEntityType;
  canonicalValue: string;
  label: string;
  confidence: ConfidenceLevel;
  attributes?: Record<string, unknown>;
}

export interface ExtractedRelationship {
  sourceType: GraphEntityType;
  sourceValue: string;
  targetType: GraphEntityType;
  targetValue: string;
  relationshipType: string;
  confidence: ConfidenceLevel;
  verificationStatus?: "automated" | "analyst_verified" | "disputed" | "coincidental_match";
  sourceKey?: string;
  observedAt: string;
  metadata?: Record<string, unknown>;
}

export interface ProviderErrorDetail {
  code: string;
  message: string;
  retryable?: boolean;
}

export interface ProviderResult<TResult = Record<string, unknown>> {
  providerId: string;
  providerName: string;
  status: ProviderStatus;
  findings: NormalizedFinding[];
  entities: ExtractedEntity[];
  relationships: ExtractedRelationship[];
  sources: SourceCitation[];
  rawSummary?: TResult;
  observedAt: string;
  queriedAt: string;
  durationMs: number;
  errors: ProviderErrorDetail[];
  rateLimit?: {
    remaining?: number;
    resetAt?: string;
  };
  confidence: ConfidenceLevel;
  sensitivity: SensitivityLevel;
}

export interface InvestigationContext {
  investigationId: string;
  workspaceId: string;
  userId: string;
  targetType: TargetType;
  rawInput: string;
  canonicalTarget: string;
  scopePurpose: string;
  externalConsentGranted: boolean;
  signal?: AbortSignal;
  extraOptions?: Record<string, unknown>;
}

export interface OsintProvider<TInput = string, TResult = Record<string, unknown>> {
  id: string;
  name: string;
  category: string;
  supportedTypes: TargetType[];
  requiresApiKey: boolean;
  apiKeyEnvVars: string[];
  freeTierAvailable: boolean;
  commercialNote: string;
  dataSentDisclosure: string;
  isExternalSubmission: boolean;

  isConfigured(): boolean;
  validateInput(input: unknown): TInput;
  execute(input: TInput, context: InvestigationContext): Promise<ProviderResult<TResult>>;
}

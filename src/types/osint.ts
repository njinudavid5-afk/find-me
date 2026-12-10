export type TargetType = 'domain' | 'ip' | 'email' | 'username' | 'hash' | 'url';

export type WorkspaceView =
  | 'profiler'
  | 'graph'
  | 'framework'
  | 'lab'
  | 'dossiers';

export type ProfilerCategory =
  | 'overview'
  | 'username'
  | 'domain_ip'
  | 'social'
  | 'email'
  | 'threat_meta';

export interface DnsRecordItem {
  type: string;
  name: string;
  ttl: number;
  data: string;
}

export interface RdapSummary {
  handle?: string;
  name?: string;
  registrar?: string;
  statuses: string[];
  createdAt?: string;
  updatedAt?: string;
  expiresAt?: string;
  nameservers: string[];
  cidr?: string;
  country?: string;
  rawUrl?: string;
}

export interface SubdomainRecord {
  hostname: string;
  issuer?: string;
  notAfter?: string;
}

export interface GeoIpSummary {
  ip: string;
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  timezone?: string;
  asn?: string;
  org?: string;
  isp?: string;
  reverseDns?: string;
}

export interface HttpSurfaceSummary {
  url: string;
  statusCode: number;
  server?: string;
  poweredBy?: string;
  title?: string;
  technologies: string[];
  securityHeaders: {
    name: string;
    present: boolean;
    value?: string;
  }[];
  redirectLocation?: string;
}

export interface WaybackSummary {
  available: boolean;
  snapshotUrl?: string;
  timestamp?: string;
  status?: string;
}

export interface PlatformPresence {
  platform: string;
  category:
    | 'Developer'
    | 'Social'
    | 'Gaming'
    | 'Community'
    | 'Identity'
    | 'Video'
    | 'Streaming'
    | 'Chat'
    | 'Professional'
    | 'Creator'
    | 'Publishing'
    | 'Audio'
    | 'Design'
    | 'Tech'
    | 'Fediverse'
    | 'Security';
  status: 'found' | 'not_found' | 'check_link' | 'rate_limited' | 'error';
  url: string;
  summary?: string;
  avatarUrl?: string;
  provider?: string;
  metadata?: Record<string, string | number>;
}

export interface DiscoveredSiteMatch {
  domain: string;
  ip: string;
  hasMail: boolean;
}

export interface WebMentionItem {
  source: string;
  category: 'Encyclopedia' | 'Social' | 'Discussion' | 'Developer' | 'Q&A';
  title: string;
  snippet?: string;
  url: string;
}

export interface EmailIntelSummary {
  email: string;
  localPart: string;
  domain: string;
  isFreeProvider: boolean;
  isDisposableCandidate: boolean;
  hasMx: boolean;
  mxHosts: string[];
  spfRecord?: string;
  dmarcRecord?: string;
  gravatarFound: boolean;
  gravatarUrl?: string;
  gravatarDisplayName?: string;
  gravatarProfileUrl?: string;
}

export interface HashIntelSummary {
  hash: string;
  possibleTypes: string[];
  length: number;
  entropy: number;
  knownFile?: {
    found: boolean;
    fileName?: string;
    fileSize?: string;
    productName?: string;
    source?: string;
  };
  pivotLinks: {
    label: string;
    url: string;
  }[];
}

export interface InvestigationEntity {
  id: string;
  label: string;
  type: 'target' | 'ip' | 'domain' | 'subdomain' | 'mx' | 'ns' | 'registrar' | 'asn' | 'social' | 'cert' | 'tech' | 'email';
  relation: string;
  pivotable: boolean;
  pivotType?: TargetType;
  metadata?: string;
}

export interface InvestigationResult {
  target: string;
  detectedType: TargetType;
  timestamp: string;
  durationMs: number;
  warnings: string[];
  dns?: {
    records: DnsRecordItem[];
    spf?: string;
    dmarc?: string;
  };
  rdap?: RdapSummary;
  subdomains?: SubdomainRecord[];
  geoIp?: GeoIpSummary;
  httpSurface?: HttpSurfaceSummary;
  wayback?: WaybackSummary;
  usernameChecks?: PlatformPresence[];
  discoveredSites?: DiscoveredSiteMatch[];
  webMentions?: WebMentionItem[];
  emailIntel?: EmailIntelSummary;
  hashIntel?: HashIntelSummary;
  entities: InvestigationEntity[];
}

export type FrameworkCheckStatus = 'unchecked' | 'investigated' | 'flagged';

export interface FrameworkTool {
  id: string;
  name: string;
  category: string;
  subcategory: string;
  description: string;
  urlTemplate: string;
  supportedTypes: TargetType[];
  registrationRequired?: boolean;
  dorkQueryTemplate?: string;
}

export interface PinnedObservable {
  id: string;
  value: string;
  type: TargetType | 'note' | 'entity';
  relation: string;
  sourceTarget: string;
  addedAt: string;
  note?: string;
}

export interface CustomGraphLink {
  id: string;
  sourceLabel: string;
  targetLabel: string;
  relation: string;
}

export interface IntelligenceDossier {
  id: string;
  title: string;
  tlp: 'TLP:CLEAR' | 'TLP:GREEN' | 'TLP:AMBER' | 'TLP:RED';
  primaryTarget: string;
  primaryType: TargetType;
  summaryNotes: string;
  createdAt: string;
  updatedAt: string;
  observables: PinnedObservable[];
  customLinks: CustomGraphLink[];
  frameworkChecks: Record<string, { status: FrameworkCheckStatus; note?: string }>;
  pivotHistory: { target: string; type: TargetType; timestamp: string }[];
}

export type TargetType = 'domain' | 'ip' | 'email' | 'username' | 'hash' | 'url' | 'phone' | 'mpesa' | 'mac';

export interface TransactionIntel {
  rawMessage: string;
  transactionCode: string;
  amount?: string;
  senderName?: string;
  senderPhone?: string;
  recipientName?: string;
  recipientPhone?: string;
  timestamp?: string;
  balance?: string;
  provider: 'M-Pesa' | 'PayPal' | 'Venmo' | 'Cash App' | 'Stripe' | 'Zelle' | 'Crypto' | 'Mobile Money';
  legalLookupLinks: Array<{label: string; url: string}>;
}

export interface AiQueryInsight {
  summary: string;
  suggestedPivots: Array<{label: string; target: string; type: TargetType}>;
  riskSummary: string;
}

export type WorkspaceView =
  | 'profiler'
  | 'overwatch'
  | 'threat_intel'
  | 'graph'
  | 'global'
  | 'framework'
  | 'lab'
  | 'dossiers'
  | 'digital_rescue'
  | 'open_map'
  | 'team_workspace'
  | 'trust_center';

export interface OpenMapLocationSession {
  sessionId: string;
  userId: string;
  displayName: string;
  lat: number;
  lng: number;
  accuracyMeters?: number;
  capturedAt: string;
  expiresAt: string;
  status: 'live' | 'stale' | 'offline' | 'revoked';
  consentGranted: boolean;
}

export type ProfilerCategory =
  | 'overview'
  | 'username'
  | 'domain_ip'
  | 'social'
  | 'email'
  | 'threat_meta'
  | 'financial';

export type SourceReliabilityTier = 'A1' | 'B2' | 'C3' | 'D4';

export interface VerityClaim {
  id: string;
  statement: string;
  classification: 'fact' | 'corroborated' | 'assumption';
  reliabilityTier: SourceReliabilityTier;
  source: string;
  evidenceUrl?: string;
}

export interface VerityContradiction {
  id: string;
  severity: 'high' | 'medium' | 'low';
  title: string;
  description: string;
  sourceA: string;
  valueA: string;
  sourceB: string;
  valueB: string;
}

export interface VeritySourceScore {
  source: string;
  tier: SourceReliabilityTier;
  tierLabel: string;
  recordCount: number;
}

export interface VerityReport {
  overallConfidence: 'high' | 'medium' | 'low';
  factsCount: number;
  assumptionsCount: number;
  contradictions: VerityContradiction[];
  claims: VerityClaim[];
  sourceReliability: VeritySourceScore[];
}

export interface ChronosEvent {
  id: string;
  timestamp: string;
  category:
    | 'registration'
    | 'certificate'
    | 'archive'
    | 'account'
    | 'exif'
    | 'network'
    | 'location'
    | 'session';
  title: string;
  description: string;
  source: string;
  evidenceUrl?: string;
  locationText?: string;
  latitude?: number;
  longitude?: number;
  signalType?:
    | 'profile_bio'
    | 'public_post'
    | 'checkin_geotag'
    | 'landmark'
    | 'exif_geotag'
    | 'network';
}

export interface BusinessAssetLink {
  id: string;
  name: string;
  assetType: 'company' | 'executive' | 'filing' | 'domain_asset' | 'registry_id' | 'infrastructure';
  identifier?: string;
  jurisdiction?: string;
  roleOrRelation: string;
  source: string;
  evidenceUrl?: string;
  reliabilityTier: SourceReliabilityTier;
}

export interface OracleInformationGap {
  id: string;
  area: string;
  description: string;
  recommendedAction: string;
  suggestedTarget?: string;
  suggestedType?: TargetType;
}

export interface OracleExplanation {
  title: string;
  statement: string;
  verificationStatus: 'verified_by_registry' | 'source_backed' | 'inference_needs_check';
  citations: Array<{label: string; url?: string}>;
}

export interface OracleAnalysis {
  summary: string;
  gaps: OracleInformationGap[];
  explanations: OracleExplanation[];
  businessAssets: BusinessAssetLink[];
  generatedAt: string;
}

export interface NexusEdgeEvidence {
  source: string;
  target: string;
  relation: string;
  evidenceSource: string;
  evidenceSnippet: string;
  evidenceUrl?: string;
  reliabilityTier: SourceReliabilityTier;
  confidence: number;
}

export interface DecryptedFileResult {
  fileName: string;
  detectedFormat: string;
  cipherOrEncoding: string;
  decrypted: boolean;
  requiresPassphrase?: boolean;
  decryptedText?: string;
  decryptedHexPreview?: string;
  byteLength: number;
  sha256Input: string;
  sha256Output?: string;
  certificateInfo?: {
    subject: string;
    issuer: string;
    validFrom: string;
    validTo: string;
    fingerprint256: string;
  };
  extractedTargets: ExtractedFileTarget[];
  notes: string[];
}

export type GlobalSectorId =
  | 'organizations'
  | 'economics'
  | 'businesses'
  | 'technology'
  | 'cybersecurity'
  | 'geographic';

export interface GlobalIntelItem {
  id: string;
  sector: GlobalSectorId;
  title: string;
  subtitle?: string;
  summary: string;
  source: string;
  url?: string;
  publishedAt?: string;
  metrics?: Record<string, string>;
  latitude?: number;
  longitude?: number;
  locationLabel?: string;
  pivotTarget?: string;
  pivotType?: TargetType;
  reliabilityTier: SourceReliabilityTier;
}

export interface GlobalResearchResult {
  query: string;
  sector: GlobalSectorId | 'all';
  timestamp: string;
  items: GlobalIntelItem[];
  groundedBrief?: string;
  citations: Array<{title: string; url: string}>;
  warnings: string[];
}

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
  resolvedHost?: string;
  attribution?: string;
  locationRole?: 'target_direct_ip' | 'hosting_server' | 'social_platform_cdn' | 'mail_server';
  updatedAt?: string;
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
  status: 'found' | 'not_found' | 'rate_limited' | 'error';
  url: string;
  handle?: string;
  displayName?: string;
  bio?: string;
  highlights?: string[];
  verifiedLinks?: string[];
  summary?: string;
  avatarUrl?: string;
  provider?: string;
  locationLabel?: string;
  locationSource?: string;
  locationPrecision?: 'exact_venue' | 'city_region' | 'country' | 'private';
  latitude?: number;
  longitude?: number;
  resolvedAddress?: string;
  associatedFrom?: string;
  publicPostClues?: UsernameLocationClue[];
  matchConfidence?: 'corroborated' | 'probable' | 'uncorrelated';
  disambiguationNote?: string;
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

export interface ResolvedMailServerIp {
  mxHost: string;
  ip: string;
  city?: string;
  region?: string;
  country?: string;
  latitude?: number;
  longitude?: number;
  asn?: string;
  org?: string;
  reverseDns?: string;
}

export interface EmailIntelSummary {
  email: string;
  localPart: string;
  domain: string;
  isFreeProvider: boolean;
  isDisposableCandidate: boolean;
  hasMx: boolean;
  mxHosts: string[];
  mxIps?: ResolvedMailServerIp[];
  spfRecord?: string;
  spfIncludes?: string[];
  spfAuthorizedRanges?: string[];
  dmarcRecord?: string;
  gmailPrivacyNote?: string;
  gravatarFound: boolean;
  gravatarUrl?: string;
  gravatarDisplayName?: string;
  gravatarProfileUrl?: string;
}

export interface EmailHeaderHopTrace {
  ip: string;
  role: 'Google / Gmail Outbound Relay' | 'External / Client Relay' | 'Mail Gateway Hop';
  geoIp?: GeoIpSummary;
  cidr?: string;
  rawHopSnippet?: string;
}

export interface HeaderTraceResponse {
  from?: string;
  returnPath?: string;
  authenticationResults?: string;
  gmailStrippedNote?: string;
  hops: EmailHeaderHopTrace[];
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

export interface IpLocatorSource {
  provider: string;
  city?: string;
  region?: string;
  country?: string;
  postal?: string;
  latitude?: number;
  longitude?: number;
  org?: string;
}

export interface IpOsintIntel {
  ip: string;
  networkClassification: 'Cloud / Datacenter' | 'Anycast Infrastructure' | 'Residential / Business ISP' | 'Tor / Anonymizer' | 'Public Network';
  anycast?: boolean;
  bgpPrefix?: string;
  asns?: string[];
  openPorts: number[];
  hostnames: string[];
  cpes: string[];
  vulns: string[];
  tags: string[];
  locatorSources: IpLocatorSource[];
  legalToolLinks: Array<{
    label: string;
    category: string;
    url: string;
  }>;
}

export interface MacLocationMatch {
  source: string;
  latitude: number;
  longitude: number;
  rangeMeters?: number;
  lastSeen?: string;
  ssid?: string;
  address?: string;
  city?: string;
  country?: string;
}

export interface LinkedPublicIpMatch {
  ip: string;
  source: string;
  evidenceUrl?: string;
  contextSnippet?: string;
  city?: string;
  region?: string;
  country?: string;
  org?: string;
  latitude?: number;
  longitude?: number;
}

export interface MacAddressIntel {
  macNormalized: string;
  ouiPrefix: string;
  ipv6Eui64Suffix?: string;
  isLocallyAdministered: boolean;
  isMulticast: boolean;
  assignmentType: 'Universal / Factory Burned-In (UAA)' | 'Locally Administered / Randomized (LAA)';
  vendor?: string;
  vendorAddress?: string;
  vendorCountry?: string;
  vendorGeo?: {
    latitude: number;
    longitude: number;
    label: string;
  };
  blockType?: string;
  blockRange?: string;
  updatedAt?: string;
  geolocationFound: boolean;
  geolocationNote: string;
  ipHuntNote: string;
  linkedPublicIps: LinkedPublicIpMatch[];
  bssidLocations: MacLocationMatch[];
  legalLookupLinks: Array<{
    label: string;
    category: string;
    url: string;
  }>;
}

export interface InvestigationEntity {
  id: string;
  label: string;
  type: 'target' | 'ip' | 'domain' | 'subdomain' | 'mx' | 'ns' | 'registrar' | 'asn' | 'social' | 'cert' | 'tech' | 'email' | 'phone' | 'financial' | 'mac' | 'threat_ioc';
  relation: string;
  pivotable: boolean;
  pivotType?: TargetType;
  metadata?: string;
  evidenceSource?: string;
  evidenceUrl?: string;
  reliabilityTier?: SourceReliabilityTier;
}

export interface ThreatAssessment {
  riskScore: number; // 0 to 100
  threatLevel: 'Critical' | 'High' | 'Medium' | 'Low' | 'Clean';
  indicators: string[];
  botProbability: number; // 0 to 100
  scamInfrastructureMatch: boolean;
  autonomousActionRecommended: string;
}

export interface MultiHopNode {
  id: string;
  label: string;
  type: string;
  hopDepth: number;
  relation: string;
  confidence: number;
}

export interface WatchlistItem {
  id: string;
  target: string;
  type: TargetType;
  addedAt: string;
  lastRiskScore: number;
  status: 'active' | 'alerted' | 'resolved';
}

export interface PublicRecordCheck {
  source: string;
  category:
    | 'Public Safety / Wanted'
    | 'Court & Legal'
    | 'Corporate & Filings'
    | 'Open Web Intelligence';
  status: 'match' | 'clear' | 'unavailable';
  title: string;
  summary?: string;
  url: string;
  imageUrl?: string;
  details?: Record<string, string>;
}

export interface SubjectPortrait {
  source: string;
  url: string;
  label: string;
}

export interface UsernameLocationClue {
  source: string;
  locationText: string;
  confidence: 'high' | 'medium' | 'low';
  signalType?:
    | 'profile_bio'
    | 'public_post'
    | 'checkin_geotag'
    | 'landmark'
    | 'exif_geotag'
    | 'network';
  publishedAt?: string;
  platform?: string;
  evidenceUrl?: string;
  snippet?: string;
  latitude?: number;
  longitude?: number;
  resolvedAddress?: string;
}

export interface MyIpTelemetry {
  ip: string;
  observationSource: 'Client Request Header' | 'Server Public Egress';
  geoIp?: GeoIpSummary;
  ipOsint?: IpOsintIntel;
  rdap?: RdapSummary;
  checkedAt: string;
}

export interface ExecutiveSubjectProfile {
  fullName: string;
  vitalStatus: 'Living / Active' | 'Deceased' | 'Active Organization' | 'Verified Active';
  primaryResidenceOrBase?: string;
  estimatedNetWorthOrHoldings?: string;
  citizenshipOrOrigin?: string;
  primaryRolesAndAffiliations: string[];
  executiveSummary: string;
  biographicalSnippet?: string;
  keyHoldingsOrEnterprises: Array<{
    name: string;
    roleOrStake: string;
    filingOrIdentifier?: string;
    url?: string;
  }>;
  verifiedOfficialProfiles: Array<{
    platform: string;
    handle: string;
    url: string;
    verified: boolean;
  }>;
  confidenceGrade: 'A1 Registry Grounded' | 'B2 Sourced Public Knowledge' | 'C3 Working Intelligence';
}

export interface ThreatIocCorrelationMatch {
  ioc: string;
  iocType: 'ip' | 'domain' | 'url' | 'hash' | 'cve';
  feedSource: string;
  malwareFamily?: string;
  threatType: string;
  confidence: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  firstSeen?: string;
  lastSeen?: string;
  tags: string[];
  referenceUrl?: string;
  details?: string;
}

export interface ThreatFeedStatus {
  source: string;
  category:
    | 'Botnet / C2'
    | 'Malware URLs'
    | 'Malware Hashes'
    | 'IOC Aggregator'
    | 'Anonymizer / Scanner'
    | 'Hijacked Netblocks'
    | 'Exploited CVEs';
  status: 'hit' | 'clean' | 'unavailable';
  entriesIndexed: number;
  latencyMs: number;
  checkedAt: string;
}

export interface ThreatIntelFeedReport {
  correlatedIocs: string[];
  matches: ThreatIocCorrelationMatch[];
  feedsChecked: ThreatFeedStatus[];
  activeMalwareMatches: number;
  cisaKevMatches: number;
  generatedAt: string;
}

export interface LiveThreatPulseItem {
  ioc: string;
  iocType: 'ip' | 'domain' | 'url' | 'hash' | 'cve';
  feedSource: string;
  malwareFamily?: string;
  threatType: string;
  tags: string[];
  firstSeen?: string;
  confidence?: number;
  referenceUrl?: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
}

export interface AutonomousHopStep {
  hop: number;
  action: string;
  target: string;
  targetType: TargetType;
  outcome: 'resolved' | 'skipped' | 'no_new_data';
  findings: string;
}

export interface ImageLandmarkClue {
  landmark: string;
  regionOrCountry?: string;
  clueType: 'landmark' | 'signage' | 'architecture' | 'environment';
  confidence: 'high' | 'medium' | 'low';
  evidence: string;
  lat?: number;
  lng?: number;
  resolvedAddress?: string;
}

export interface FaceCorrelationBundle {
  summary: string;
  visualPerceptualHash: string;
  faces: DetectedFaceInfo[];
  exifLocation?: FileLocationClue;
  geotagStatus?: 'gps_verified' | 'coordinates_found' | 'no_geotag';
  captureTimestamp?: string;
  landmarkClues?: ImageLandmarkClue[];
  allLocationClues?: FileLocationClue[];
  deviceClues: string[];
  extractedTargets: ExtractedFileTarget[];
}

export interface SearchTargetHints {
  targetName?: string;
  preferredSite?: string;
  locationHint?: string;
  ipAddress?: string;
  metaUsernames?: string[];
  facePhoto?: {
    fileName: string;
    mimeType: string;
    dataBase64: string;
  };
  autoPilot?: boolean;
}

export interface NearbyCameraSignal {
  id: string;
  title: string;
  cameraType: 'surveillance' | 'traffic' | 'webcam' | 'public_stream';
  lat: number;
  lng: number;
  distanceKm: number;
  operator?: string;
  direction?: string;
  surveillanceZone?: string;
  mapUrl: string;
  streetViewUrl: string;
  streamOrSourceUrl?: string;
  source: string;
}

export interface OverheadSatelliteSignal {
  noradId: number;
  name: string;
  category: 'Station' | 'EO Imaging' | 'Weather' | 'Comms & Nav';
  lat: number;
  lng: number;
  altitudeKm: number;
  velocityKms: number;
  elevationDeg: number;
  azimuthDeg: number;
  groundRangeKm: number;
  overheadStatus: 'directly_overhead' | 'in_horizon' | 'approaching';
  footprintRadiusKm: number;
  source: string;
}

export interface NearbyAircraftSignal {
  icao24: string;
  callsign: string;
  originCountry: string;
  lat: number;
  lng: number;
  altitudeMeters?: number;
  velocityMs?: number;
  headingDeg?: number;
  distanceKm: number;
  source: string;
}

export interface GeoOverwatchReport {
  anchorLat: number;
  anchorLng: number;
  anchorLabel: string;
  anchorSource: string;
  radiusKm: number;
  checkedAt: string;
  cameras: NearbyCameraSignal[];
  satellites: OverheadSatelliteSignal[];
  aircraft: NearbyAircraftSignal[];
  warnings: string[];
}

export interface ActivityWatchTarget {
  id: string;
  platform: string;
  handle: string;
  url: string;
}

export interface ActivitySnapshot {
  targetId: string;
  platform: string;
  handle: string;
  url: string;
  checkedAt: string;
  probeStatus: 'accessible' | 'rate_limited' | 'not_found' | 'unsupported';
  signalMethod: string;
  fingerprint: string;
  latestActivityAt?: string;
  latestActivityLabel?: string;
  statsSummary?: string;
  onlineState?: 'active_recently' | 'live_now' | 'unknown';
}

export interface ActivityAlertEvent {
  id: string;
  targetId: string;
  platform: string;
  handle: string;
  url: string;
  detectedAt: string;
  changeType:
    | 'new_activity_timestamp'
    | 'presence_updated'
    | 'stats_changed'
    | 'profile_updated';
  confidence: 'high' | 'medium';
  summary: string;
  previousValue?: string;
  currentValue?: string;
  signalMethod: string;
}

export interface ActivityWatchCheckResponse {
  checkedAt: string;
  snapshots: ActivitySnapshot[];
  alerts: ActivityAlertEvent[];
  warnings: string[];
}

export interface InvestigationResult {
  geoOverwatch?: GeoOverwatchReport;
  target: string;
  detectedType: TargetType;
  timestamp: string;
  durationMs: number;
  warnings: string[];
  activeHints?: SearchTargetHints;
  threatAssessment?: ThreatAssessment;
  threatIntel?: ThreatIntelFeedReport;
  autonomousLog?: AutonomousHopStep[];
  faceIntel?: FaceCorrelationBundle;
  multiHopGraph?: {
    nodes: MultiHopNode[];
    links: Array<{source: string; target: string; relation: string}>;
  };
  nexusEdges?: NexusEdgeEvidence[];
  verity?: VerityReport;
  chronos?: ChronosEvent[];
  oracle?: OracleAnalysis;
  executiveProfile?: ExecutiveSubjectProfile;
  dns?: {
    records: DnsRecordItem[];
    spf?: string;
    dmarc?: string;
  };
  rdap?: RdapSummary;
  subdomains?: SubdomainRecord[];
  geoIp?: GeoIpSummary;
  ipOsint?: IpOsintIntel;
  httpSurface?: HttpSurfaceSummary;
  wayback?: WaybackSummary;
  usernameChecks?: PlatformPresence[];
  discoveredSites?: DiscoveredSiteMatch[];
  webMentions?: WebMentionItem[];
  emailIntel?: EmailIntelSummary;
  hashIntel?: HashIntelSummary;
  transactionIntel?: TransactionIntel;
  macIntel?: MacAddressIntel;
  publicRecords?: PublicRecordCheck[];
  subjectPortraits?: SubjectPortrait[];
  profileLocations?: UsernameLocationClue[];
  entityDisambiguation?: {
    status: 'locked_target' | 'disambiguated_by_filter' | 'ambiguous';
    targetPersona: string;
    corroboratedCount: number;
    uncorrelatedCount: number;
    activeConstraints: string[];
    summary: string;
  };
  aiInsight?: AiQueryInsight;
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
  type: TargetType | 'note' | 'entity' | 'financial';
  relation: string;
  sourceTarget: string;
  addedAt: string;
  note?: string;
  sourceAttribution?: string;
  reliabilityTier?: SourceReliabilityTier;
  sha256Integrity?: string;
}

export interface CustomGraphLink {
  id: string;
  sourceLabel: string;
  targetLabel: string;
  relation: string;
  evidenceSource?: string;
  evidenceUrl?: string;
  reliabilityTier?: SourceReliabilityTier;
}

export interface VaultRevision {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  summary: string;
  integrityHash: string;
}

export interface VaultAccessControl {
  accessMode: 'open_session' | 'read_only' | 'passcode_locked';
  authorizedInvestigator: string;
  isLocked?: boolean;
  lockedPayload?: {
    version: 1;
    alg: 'AES-256-GCM';
    kdf: 'PBKDF2-SHA256';
    iterations: number;
    salt: string;
    iv: string;
    ciphertext: string;
  };
  passcodeHashPreview?: string;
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
  revisions?: VaultRevision[];
  accessControl?: VaultAccessControl;
  integrityDigest?: string;
}

export interface ExtractedFileTarget {
  value: string;
  type: TargetType;
  reason: string;
  confidence: 'high' | 'medium' | 'low';
  sourceFile: string;
}

export interface FileLocationClue {
  label: string;
  source: string;
  lat?: number;
  lng?: number;
  signalType?: 'exif_geotag' | 'written_coords' | 'landmark' | 'visual_clue';
  publishedAt?: string;
}

export interface ReverseFaceSearchLink {
  engine: string;
  label: string;
  url: string;
  description: string;
}

export interface FaceWebMatch {
  source: string;
  title: string;
  url: string;
  snippet?: string;
  thumbnailUrl?: string;
  category?: string;
  pivotTarget?: string;
  pivotType?: TargetType;
}

export interface DetectedFaceInfo {
  id: string;
  label: string;
  confidence: 'high' | 'medium' | 'low';
  attributes?: {
    estimatedAge?: string;
    genderExpression?: string;
    hairColor?: string;
    facialHair?: string;
    glasses?: string;
    features?: string[];
  };
  searchQueriesUsed?: string[];
  pulledResults?: FaceWebMatch[];
  reverseSearchLinks: ReverseFaceSearchLink[];
}

export interface FaceRecognitionIntel {
  facesDetected: number;
  faces: DetectedFaceInfo[];
  visualPerceptualHash: string;
  autoSearchedAt?: string;
  crossMatches?: Array<{
    matchedFileName: string;
    similarityScore: number;
    description: string;
  }>;
}

export interface FileAnalysisResult {
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  summary: string;
  targets: ExtractedFileTarget[];
  exifTags?: Array<{ tag: string; value: string }>;
  geotagStatus?: 'gps_verified' | 'coordinates_found' | 'no_geotag';
  captureTimestamp?: string;
  landmarkClues?: ImageLandmarkClue[];
  deviceClues?: string[];
  locationClues?: FileLocationClue[];
  faceRecognition?: FaceRecognitionIntel;
}

// -------------------------------------------------------------
// UNIFIED FINDME GEOSPATIAL ENGINE SPECIFICATION (DIRECTIVE 11)
// -------------------------------------------------------------

export type GeoSourceKind =
  | 'device_gps'
  | 'social_import'
  | 'aviation_adsb'
  | 'camera_public'
  | 'satellite_pass'
  | 'exif_metadata'
  | 'ip_approximate'
  | 'user_share'
  | 'earthquake_usgs'
  | 'hazard_eonet'
  | 'weather_noaa'
  | 'weather_meteo'
  | 'visual_geo';

export interface UnifiedLocationEvent {
  event_id: string;
  entity_id: string;
  device_id: string;
  source: GeoSourceKind;
  source_provider: string;
  latitude: number;
  longitude: number;
  accuracy_meters?: number | null;
  altitude_meters?: number | null;
  heading_deg?: number | null;
  speed_mps?: number | null;
  source_timestamp: string;
  received_timestamp: string;
  verification_status: 'verified' | 'unverified' | 'approximate';
  freshness_status: 'current' | 'stale' | 'historical' | 'expired';
  consent_status: 'authorized' | 'public_sensor' | 'revoked' | 'pending';
  metadata: Record<string, unknown>;
}

export interface RegisteredGeoDevice {
  device_id: string;
  owner_id: string;
  device_name: string;
  registered_at: string;
  sharing_enabled: boolean;
  sharing_expires_at?: string;
  last_event?: UnifiedLocationEvent;
}

export interface GeoEntityRecord {
  entity_id: string;
  name: string;
  entity_type: 'person' | 'target' | 'operator' | 'asset' | 'aircraft' | 'sensor' | 'environmental';
  latest_location?: UnifiedLocationEvent;
  location_count: number;
  last_updated: string;
}

export interface GeoEngineSourceStatus {
  source_id: string;
  name: string;
  category: 'gps' | 'aviation' | 'cameras' | 'satellites' | 'exif' | 'social' | 'ip' | 'earthquakes' | 'hazards' | 'weather';
  enabled: boolean;
  status: 'online' | 'degraded' | 'offline' | 'unconfigured';
  message: string;
  last_check: string;
  record_count: number;
  latency_ms?: number;
}

export interface EarthquakeRecord {
  id: string;
  place: string;
  mag: number;
  lat: number;
  lng: number;
  depthKm: number;
  time: string;
  alert: string | null;
  tsunami: number;
  url: string;
}

export interface HazardEventRecord {
  id: string;
  title: string;
  category: string;
  lat: number;
  lng: number;
  date: string;
  source: string;
  url?: string;
}

export interface SevereWeatherAlertRecord {
  id: string;
  event: string;
  headline: string;
  severity: 'Extreme' | 'Severe' | 'Moderate' | 'Minor' | 'Unknown';
  urgency: string;
  areaDesc: string;
  lat: number;
  lng: number;
  effective: string;
  expires: string;
}

export interface WeatherTelemetry {
  temperatureC: number;
  humidityPercent: number;
  windSpeedKmh: number;
  weatherCode: number;
  weatherDesc: string;
  aqi: number;
  pm25: number;
  pm10: number;
  lat: number;
  lng: number;
  timestamp: string;
}

export interface PublicEnvironmentBundle {
  earthquakes: EarthquakeRecord[];
  hazards: HazardEventRecord[];
  weatherAlerts: SevereWeatherAlertRecord[];
  weatherTelemetry: WeatherTelemetry | null;
  aircraft: NearbyAircraftSignal[];
  satellites: OverheadSatelliteSignal[];
  cameras: NearbyCameraSignal[];
  sourceStatuses: GeoEngineSourceStatus[];
  timestamp: string;
}

export interface IpGeolocationLookupResult {
  query: string;
  resolvedIp: string;
  resolvedHost?: string;
  attribution: string;
  geoIp: GeoIpSummary;
  ipOsint?: IpOsintIntel;
  rdap?: RdapSummary;
  timestamp: string;
}

export interface VideoContainerMetadata {
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  containerFormat: 'mp4_mov' | 'webm_mkv' | 'unknown';
  majorBrand?: string;
  compatibleBrands: string[];
  durationSeconds?: number;
  creationTimeUtc?: string;
  modificationTimeUtc?: string;
  deviceMake?: string;
  deviceModel?: string;
  softwareEncoder?: string;
  gps?: {
    latitude: number;
    longitude: number;
    altitudeMeters?: number;
    rawIso6709: string;
    sourceAtom: string;
  };
  atomsFound: string[];
  metadataTags: Array<{tag: string; value: string}>;
  notes: string[];
}

export interface VisualGeoFeatureSignature {
  objectType: string;
  primaryColors: string[];
  secondaryColors: string[];
  architectureAndMaterials: string[];
  terrainAndSky: string;
  lightingAndTimeHint: string;
  microTextAndNumbers: string[];
  visibleHandlesOrWatermarks: string[];
  candidateRegionHint?: string;
  ocrTranscript?: string;
  searchQueries: string[];
}

export interface VisualGeoCandidate {
  id: string;
  name: string;
  cityOrRegion?: string;
  country?: string;
  confidence: 'high' | 'medium' | 'low';
  reasoning: string;
  matchingClues: string[];
  referenceUrl?: string;
  lat?: number;
  lng?: number;
  resolvedAddress?: string;
}

export interface VisualGeoCitation {
  title: string;
  url: string;
  source: string;
}

export interface VisualGeoAnalysisResult {
  mode: 'full' | 'micro_ocr';
  analyzedAt: string;
  signature: VisualGeoFeatureSignature;
  candidates: VisualGeoCandidate[];
  citations: VisualGeoCitation[];
  queriesExecuted: string[];
  groundingSummary?: string;
  warnings: string[];
}

export interface MapFocusRequest {
  lat: number;
  lng: number;
  zoom: number;
  tileMode?: 'osm' | 'satellite' | 'dark' | 'topo';
  markerId?: string;
  nonce: number;
}

export type WorkspaceRole = 'admin' | 'analyst' | 'viewer';

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  actor: string;
  role: WorkspaceRole;
  action: string;
  targetSummary: string;
  outcome: 'success' | 'denied' | 'error' | 'rate_limited';
  ipPrefix: string;
  prevHash: string;
  entryHash: string;
}

export interface WorkspaceMemberSummary {
  handle: string;
  role: WorkspaceRole;
  createdAt: string;
  policyAcceptedAt?: string;
  activeSessions: number;
}

export interface UsageSummary {
  scope: 'workspace' | 'account';
  counters: {
    investigations: number;
    visualGeo: number;
    videoMetadata: number;
    fileAnalysis: number;
    ipLookups: number;
    headerTraces: number;
    faceSearches: number;
    threatIntel: number;
    rateLimited: number;
    errors: number;
    lastActivityAt?: string;
  };
  quotas: {
    globalPerMinute: number;
    authPerMinute: number;
    aiPerMinute: number;
    aiPerHour: number;
    aiUsedThisMinute: number;
    aiUsedThisHour: number;
  };
  persistenceMode: 'cloud_firestore' | 'ephemeral_memory';
  commercialConfig: {
    customGeocoderConfigured: boolean;
    customTileServerConfigured: boolean;
    sessionSecretConfigured: boolean;
    allowedOriginsConfigured: boolean;
    abuseChKeyConfigured: boolean;
  };
  measuredAt: string;
}





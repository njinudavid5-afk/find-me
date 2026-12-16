import React, {useMemo, useState} from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  Bookmark,
  Building2,
  Camera,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  CreditCard,
  Cpu,
  Download,
  FileImage,
  FileText,
  GitCompare,
  Globe,
  Hash,
  Lightbulb,
  Mail,
  MapPin,
  MessageSquare,
  Phone,
  Satellite,
  Scale,
  Search,
  Share2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UserCheck,
  Video,
  XCircle,
} from 'lucide-react';
import type {
  CustomGraphLink,
  GeoOverwatchReport,
  HeaderTraceResponse,
  InvestigationResult,
  MyIpTelemetry,
  PinnedObservable,
  PlatformPresence,
  ProfilerCategory,
  TargetType,
} from '../types/osint';
import type {UploadedFileForExport} from '../utils/forensics';
import {ActivityWatchCard} from './ActivityWatchCard';
import {EntityGraphView} from './EntityGraphView';
import type {LabHelperTab} from './LabView';
import {OpenSourceMap, type OpenSourceMapMarker} from './OpenSourceMap';

interface ProfilerViewProps {
  authSession?: {
    token: string;
    transportKeyBase64: string;
  } | null;
  result: InvestigationResult | null;
  loading: boolean;
  error: string | null;
  activeCategory: ProfilerCategory;
  onPivot: (target: string, type?: TargetType) => void;
  onPinObservable: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues: Set<string>;
  onOpenToolsTab: () => void;
  onOpenHelperTab?: (tab: LabHelperTab) => void;
  onOpenThreatFeeds?: () => void;
  isDark?: boolean;
  uploadedFiles?: UploadedFileForExport[];
  resultsHistory?: InvestigationResult[];
  headerTraces?: HeaderTraceResponse[];
  myIpTelemetry?: MyIpTelemetry | null;
  loadingMyIp?: boolean;
  onCheckMyIp?: () => void;
  onDownloadHtmlReport?: () => void;
  onDownloadMarkdownReport?: () => void;
  customLinks?: CustomGraphLink[];
  onAddCustomLink?: (link: Omit<CustomGraphLink, 'id'>) => void;
  liveOverwatch?: GeoOverwatchReport | null;
  onOpenOverwatch?: () => void;
}

export const ProfilerView: React.FC<ProfilerViewProps> = ({
  authSession = null,
  result,
  loading,
  error,
  onPivot,
  onPinObservable,
  pinnedValues,
  onOpenHelperTab,
  onOpenThreatFeeds,
  isDark = false,
  uploadedFiles = [],
  resultsHistory = [],
  myIpTelemetry,
  loadingMyIp = false,
  onDownloadHtmlReport,
  onDownloadMarkdownReport,
  customLinks = [],
  onAddCustomLink,
  liveOverwatch,
  onOpenOverwatch,
}) => {
  const [dossierLens, setDossierLens] = useState<'all' | 'executive' | 'threat' | 'accounts' | 'network'>('all');
  const [accountFilter, setAccountFilter] = useState<'all' | 'Social' | 'Gaming' | 'Developer'>('all');
  const [showUnmatchedAccounts, setShowUnmatchedAccounts] = useState(false);
  const [showUncorrelatedAccounts, setShowUncorrelatedAccounts] = useState(false);
  const [profileSearchQuery, setProfileSearchQuery] = useState('');
  const [failedAvatars, setFailedAvatars] = useState<Record<string, boolean>>({});
  const [showDnsDetails, setShowDnsDetails] = useState(false);
  const [showSubdomains, setShowSubdomains] = useState(false);
  const [showSecurityHeaders, setShowSecurityHeaders] = useState(false);
  const [subdomainFilter, setSubdomainFilter] = useState('');
  const [copiedTxCode, setCopiedTxCode] = useState(false);
  const [showRawTxMemo, setShowRawTxMemo] = useState(false);
  const [verityFilter, setVerityFilter] = useState<'all' | 'fact' | 'corroborated' | 'assumption'>('all');

  const filteredSubdomains = useMemo(() => {
    if (!result?.subdomains) return [];
    const q = subdomainFilter.trim().toLowerCase();
    if (!q) return result.subdomains;
    return result.subdomains.filter((s) => s.hostname.toLowerCase().includes(q));
  }, [result?.subdomains, subdomainFilter]);

  const filteredAccounts = useMemo(() => {
    const list = result?.usernameChecks ?? [];
    const q = profileSearchQuery.trim().toLowerCase();
    const prefSite = result?.activeHints?.preferredSite?.toLowerCase() ?? '';
    const hasZeroVerified = !list.some(
      (u) => u.status === 'found' && (showUncorrelatedAccounts || u.matchConfidence !== 'uncorrelated')
    );

    const matching = list.filter((item) => {
      const isPreferredMatch =
        Boolean(prefSite) &&
        (item.platform.toLowerCase().includes(prefSite) || item.url.toLowerCase().includes(prefSite));
      const isAutoVisibleGated =
        item.status === 'rate_limited' && (isPreferredMatch || hasZeroVerified);

      if (!showUnmatchedAccounts && item.status !== 'found' && !isAutoVisibleGated) return false;
      if (!showUncorrelatedAccounts && item.status === 'found' && item.matchConfidence === 'uncorrelated') {
        return false;
      }
      if (accountFilter === 'Gaming' && item.category !== 'Gaming') return false;
      if (
        accountFilter === 'Developer' &&
        item.category !== 'Developer' &&
        item.category !== 'Tech' &&
        item.category !== 'Security'
      ) {
        return false;
      }
      if (
        accountFilter === 'Social' &&
        (item.category === 'Gaming' || item.category === 'Developer' || item.category === 'Tech' || item.category === 'Security')
      ) {
        return false;
      }
      if (q) {
        const haystack = [
          item.platform,
          item.handle,
          item.displayName,
          item.bio,
          item.summary,
          ...(item.highlights ?? []),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });

    const rank = (c: PlatformPresence): number => {
      const prefBoost =
        prefSite && (c.platform.toLowerCase().includes(prefSite) || c.url.toLowerCase().includes(prefSite))
          ? -10
          : 0;
      const base =
        c.status === 'found'
          ? c.matchConfidence === 'corroborated'
            ? 0
            : c.matchConfidence === 'uncorrelated'
              ? 2
              : 1
          : c.status === 'rate_limited'
            ? 3
            : 4;
      return prefBoost + base;
    };

    return [...matching].sort((a, b) => rank(a) - rank(b));
  }, [
    result?.usernameChecks,
    result?.activeHints?.preferredSite,
    accountFilter,
    showUnmatchedAccounts,
    showUncorrelatedAccounts,
    profileSearchQuery,
  ]);

  // Strict single-target portrait aggregation (never pull portraits from unrelated uploads)
  const collectedPortraits = useMemo(() => {
    const list: Array<{url: string; label: string; source: string}> = [];
    const seen = new Set<string>();
    for (const p of result?.subjectPortraits ?? []) {
      if (!seen.has(p.url)) {
        seen.add(p.url);
        list.push(p);
      }
    }
    return list.slice(0, 8);
  }, [result?.subjectPortraits]);

  // Strict single-target IP aggregation (never mix previous targets, headers, uploads, or analyst IP)
  const collectiveIps = useMemo(() => {
    if (!result) return [];
    const ips = new Set<string>();
    if (result.geoIp?.ip) ips.add(result.geoIp.ip);
    for (const mx of result.emailIntel?.mxIps ?? []) ips.add(mx.ip);
    for (const ipm of result.macIntel?.linkedPublicIps ?? []) ips.add(ipm.ip);
    return Array.from(ips);
  }, [result]);

  // Strict single-target verified identifiers (zero cross-target contamination)
  const masterIdentifiers = useMemo(() => {
    const names = new Set<string>();
    const emails = new Set<string>();
    const phones = new Set<string>();
    const macs = new Set<string>();
    const locations = new Set<string>();

    if (result) {
      if (result.executiveProfile?.fullName && result.executiveProfile.fullName.toLowerCase() !== result.target.toLowerCase()) {
        names.add(result.executiveProfile.fullName);
      }
      if (result.detectedType === 'email') emails.add(result.target);
      if (result.detectedType === 'phone') phones.add(result.target);
      if (result.detectedType === 'mac') macs.add(result.macIntel?.macNormalized || result.target);
      if (result.macIntel?.macNormalized) macs.add(result.macIntel.macNormalized);
      if (result.emailIntel?.email) emails.add(result.emailIntel.email);
      if (result.emailIntel?.gravatarDisplayName) names.add(result.emailIntel.gravatarDisplayName);
      if (result.transactionIntel?.senderName) names.add(result.transactionIntel.senderName);
      if (result.transactionIntel?.recipientName) names.add(result.transactionIntel.recipientName);
      if (result.transactionIntel?.senderPhone) phones.add(result.transactionIntel.senderPhone);
      if (result.geoIp && (result.detectedType === 'ip' || result.detectedType === 'domain' || result.detectedType === 'url' || result.detectedType === 'email' || result.detectedType === 'mac')) {
        const place = [result.geoIp.city, result.geoIp.region, result.geoIp.country].filter(Boolean).join(', ');
        if (place) locations.add(place);
      }
      for (const bssidLoc of result.macIntel?.bssidLocations ?? []) {
        const place = bssidLoc.address || [bssidLoc.city, bssidLoc.country].filter(Boolean).join(', ');
        if (place) locations.add(place);
      }
      for (const p of result.usernameChecks ?? []) {
        if (p.status !== 'found') continue;
        const meta = p.metadata ?? {};
        if (typeof meta.Name === 'string' && meta.Name.trim()) names.add(meta.Name.trim());
        if (typeof meta.Location === 'string' && meta.Location.trim()) locations.add(meta.Location.trim());
      }
      for (const loc of result.profileLocations ?? []) {
        locations.add(loc.locationText);
      }
    }

    return {
      names: Array.from(names),
      emails: Array.from(emails),
      phones: Array.from(phones),
      macs: Array.from(macs),
      locations: Array.from(locations),
    };
  }, [result]);

  const macVisualMap = useMemo(() => {
    const mac = result?.macIntel;
    if (!mac) {
      return {markers: [] as OpenSourceMapMarker[], hasDirectPin: false, caption: ''};
    }

    const markers: OpenSourceMapMarker[] = [];
    const seenIps = new Set<string>();
    let hasDirectPin = false;

    mac.bssidLocations.forEach((loc, idx) => {
      hasDirectPin = true;
      markers.push({
        id: `mac-bssid-${idx}-${loc.latitude.toFixed(5)}-${loc.longitude.toFixed(5)}`,
        title: `Wi-Fi BSSID ${mac.macNormalized}${loc.ssid ? ` (${loc.ssid})` : ''}`,
        subtitle: [
          loc.source,
          loc.address || [loc.city, loc.country].filter(Boolean).join(', '),
          loc.rangeMeters ? `±${loc.rangeMeters}m` : '',
        ]
          .filter(Boolean)
          .join(' · '),
        kind: 'exif',
        lat: loc.latitude,
        lng: loc.longitude,
      });
    });

    for (const ipMatch of mac.linkedPublicIps) {
      if (typeof ipMatch.latitude === 'number' && typeof ipMatch.longitude === 'number') {
        hasDirectPin = true;
        seenIps.add(ipMatch.ip);
        markers.push({
          id: `mac-ip-${ipMatch.ip}`,
          title: `MAC-Linked IP: ${ipMatch.ip}`,
          subtitle: [
            ipMatch.source,
            [ipMatch.city, ipMatch.region, ipMatch.country, ipMatch.org].filter(Boolean).join(', '),
          ]
            .filter(Boolean)
            .join(' · '),
          kind: 'ip',
          lat: ipMatch.latitude,
          lng: ipMatch.longitude,
        });
      }
    }

    if (
      result?.geoIp &&
      !seenIps.has(result.geoIp.ip) &&
      typeof result.geoIp.latitude === 'number' &&
      typeof result.geoIp.longitude === 'number'
    ) {
      hasDirectPin = true;
      seenIps.add(result.geoIp.ip);
      markers.push({
        id: `mac-geoip-${result.geoIp.ip}`,
        title: `Resolved Public IP: ${result.geoIp.ip}`,
        subtitle: [
          result.geoIp.org ?? result.geoIp.isp,
          [result.geoIp.city, result.geoIp.region, result.geoIp.country].filter(Boolean).join(', '),
        ]
          .filter(Boolean)
          .join(' · ') || 'Public IP Geolocation',
        kind: 'ip',
        lat: result.geoIp.latitude,
        lng: result.geoIp.longitude,
      });
    }

    if (!hasDirectPin) {
      if (
        myIpTelemetry?.geoIp &&
        typeof myIpTelemetry.geoIp.latitude === 'number' &&
        typeof myIpTelemetry.geoIp.longitude === 'number'
      ) {
        markers.push({
          id: `mac-nat-gateway-${myIpTelemetry.ip}`,
          title: `Active Network IP: ${myIpTelemetry.ip}`,
          subtitle: `NAT Gateway / Local Public IP · ${
            [
              myIpTelemetry.geoIp.city,
              myIpTelemetry.geoIp.region,
              myIpTelemetry.geoIp.country,
              myIpTelemetry.geoIp.org ?? myIpTelemetry.geoIp.isp,
            ]
              .filter(Boolean)
              .join(', ') || 'Observer network'
          }`,
          kind: 'ip',
          lat: myIpTelemetry.geoIp.latitude,
          lng: myIpTelemetry.geoIp.longitude,
        });
      }
      if (mac.vendorGeo) {
        markers.push({
          id: `mac-vendor-hq-${mac.ouiPrefix}`,
          title: `${mac.vendor || 'IEEE OUI'} HQ`,
          subtitle: `Manufacturer Registry Origin (Not device GPS) · ${mac.vendorGeo.label}`,
          kind: 'clue',
          lat: mac.vendorGeo.latitude,
          lng: mac.vendorGeo.longitude,
        });
      }
    }

    const caption = hasDirectPin
      ? `MAC BSSID & Linked IP Map · ${mac.macNormalized}`
      : myIpTelemetry?.geoIp
        ? `Active Network Public IP & IEEE Vendor Origin · ${mac.macNormalized}`
        : `IEEE Hardware Manufacturer Origin · ${mac.macNormalized}`;

    return {markers, hasDirectPin, caption};
  }, [result?.macIntel, result?.geoIp, myIpTelemetry]);

  const profileLocationMarkers = useMemo<OpenSourceMapMarker[]>(() => {
    const markers: OpenSourceMapMarker[] = [];
    const seenCoords = new Set<string>();
    for (const [idx, loc] of (result?.profileLocations ?? []).entries()) {
      if (typeof loc.latitude === 'number' && typeof loc.longitude === 'number') {
        const coordKey = `${loc.latitude.toFixed(4)},${loc.longitude.toFixed(4)}`;
        seenCoords.add(coordKey);
        markers.push({
          id: `profile-loc-${idx}-${loc.latitude.toFixed(4)}-${loc.longitude.toFixed(4)}`,
          title: `${loc.locationText} (${loc.source})`,
          subtitle:
            loc.resolvedAddress ||
            loc.snippet ||
            `${loc.confidence.toUpperCase()} confidence public profile disclosure`,
          kind: loc.confidence === 'high' ? 'exif' : 'clue',
          lat: loc.latitude,
          lng: loc.longitude,
          timestamp: loc.publishedAt || result?.timestamp,
          provider: `${loc.source} (Public Profile Disclosure)`,
          metadata: loc.evidenceUrl ? {url: loc.evidenceUrl} : undefined,
        });
      }
    }
    for (const [idx, acct] of (result?.usernameChecks ?? []).entries()) {
      if (
        acct.status === 'found' &&
        typeof acct.latitude === 'number' &&
        typeof acct.longitude === 'number'
      ) {
        const coordKey = `${acct.latitude.toFixed(4)},${acct.longitude.toFixed(4)}`;
        if (seenCoords.has(coordKey)) continue;
        seenCoords.add(coordKey);
        markers.push({
          id: `social-acct-loc-${acct.platform}-${idx}`,
          title: `${acct.locationLabel || acct.platform} (${acct.platform})`,
          subtitle:
            acct.resolvedAddress ||
            `${acct.locationSource || 'Public Profile'} · ${acct.handle || acct.platform}`,
          kind: acct.locationPrecision === 'exact_venue' ? 'exif' : 'clue',
          lat: acct.latitude,
          lng: acct.longitude,
          timestamp: result?.timestamp,
          provider: `${acct.platform} Public Profile`,
          metadata: {url: acct.url},
        });
      }
    }
    if (
      result?.geoIp &&
      typeof result.geoIp.latitude === 'number' &&
      typeof result.geoIp.longitude === 'number'
    ) {
      const isInfraServer =
        result.geoIp.locationRole === 'hosting_server' ||
        result.geoIp.locationRole === 'social_platform_cdn';
      markers.push({
        id: `social-host-geoip-${result.geoIp.ip}`,
        title: `${isInfraServer ? 'Server Host IP' : 'IP'} ${result.geoIp.ip}${
          result.geoIp.resolvedHost ? ` (${result.geoIp.resolvedHost})` : ''
        }`,
        subtitle: [
          [result.geoIp.city, result.geoIp.region, result.geoIp.country].filter(Boolean).join(', ') ||
            'Public Network Routing Node',
          result.geoIp.org || result.geoIp.isp,
        ]
          .filter(Boolean)
          .join(' · '),
        kind: 'ip',
        lat: result.geoIp.latitude,
        lng: result.geoIp.longitude,
        timestamp: result.geoIp.updatedAt || result.timestamp,
        provider:
          result.geoIp.attribution || 'FindMe Inbuilt Secure IP Geolocator (IPWhois / IPinfo)',
        metadata: {
          ip: result.geoIp.ip,
          resolvedHost: result.geoIp.resolvedHost,
          isp_org: result.geoIp.org ?? result.geoIp.isp,
          locationRole: result.geoIp.locationRole,
        },
      });
    }
    return markers;
  }, [result?.profileLocations, result?.usernameChecks, result?.geoIp, result?.timestamp]);

  // Chronos cross-session drift comparison against older snapshots of the same target
  const chronosDrift = useMemo(() => {
    if (!result) return null;
    const prior = resultsHistory.find(
      (r) =>
        r.target.toLowerCase() === result.target.toLowerCase() &&
        r.detectedType === result.detectedType &&
        r.timestamp !== result.timestamp
    );
    if (!prior) return null;

    const changes: Array<{field: string; previous: string; current: string}> = [];
    if ((prior.geoIp?.ip ?? '') !== (result.geoIp?.ip ?? '')) {
      changes.push({
        field: 'Resolved IP',
        previous: prior.geoIp?.ip || 'None',
        current: result.geoIp?.ip || 'None',
      });
    }
    const priorPorts = (prior.ipOsint?.openPorts ?? []).join(', ');
    const currPorts = (result.ipOsint?.openPorts ?? []).join(', ');
    if (priorPorts !== currPorts) {
      changes.push({
        field: 'Open Ports',
        previous: priorPorts || 'None',
        current: currPorts || 'None',
      });
    }
    const priorFound = (prior.usernameChecks ?? []).filter((u) => u.status === 'found').length;
    const currFound = (result.usernameChecks ?? []).filter((u) => u.status === 'found').length;
    if (priorFound !== currFound) {
      changes.push({
        field: 'Verified Accounts',
        previous: `${priorFound}`,
        current: `${currFound}`,
      });
    }
    const priorDns = prior.dns?.records.length ?? 0;
    const currDns = result.dns?.records.length ?? 0;
    if (priorDns !== currDns) {
      changes.push({
        field: 'DNS Records',
        previous: `${priorDns}`,
        current: `${currDns}`,
      });
    }
    const priorLocs = (prior.profileLocations ?? []).map((l) => l.locationText).join('; ');
    const currLocs = (result.profileLocations ?? []).map((l) => l.locationText).join('; ');
    if (priorLocs !== currLocs) {
      changes.push({
        field: 'Public Locations',
        previous: priorLocs || 'None',
        current: currLocs || 'None',
      });
    }

    return {
      previousTimestamp: prior.timestamp,
      changes,
    };
  }, [result, resultsHistory]);

  const filteredVerityClaims = useMemo(() => {
    const claims = result?.verity?.claims ?? [];
    if (verityFilter === 'all') return claims;
    return claims.filter((c) => c.classification === verityFilter);
  }, [result?.verity?.claims, verityFilter]);

  const renderSaveButton = (
    value: string,
    type: PinnedObservable['type'],
    relation: string
  ) => {
    const isSaved = pinnedValues.has(value);
    return (
      <button
        onClick={() =>
          onPinObservable({
            value,
            type,
            relation,
            sourceTarget: result?.target ?? '',
          })
        }
        className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
          isSaved
            ? 'text-emerald-700 dark:text-emerald-400 bg-emerald-500/10'
            : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
        }`}
      >
        {isSaved ? <Check className="w-3.5 h-3.5" /> : <Bookmark className="w-3.5 h-3.5" />}
        <span>{isSaved ? 'Saved' : 'Save'}</span>
      </button>
    );
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <div className="h-28 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 animate-pulse">
          <div className="h-4 w-48 bg-slate-200 dark:bg-slate-800 rounded mb-3" />
          <div className="h-3 w-72 bg-slate-100 dark:bg-slate-800/70 rounded" />
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {[0, 1, 2].map((i) => (
            <div
              key={i}
              className="h-32 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 animate-pulse"
            >
              <div className="h-3 w-24 bg-slate-200 dark:bg-slate-800 rounded mb-3" />
              <div className="h-5 w-40 bg-slate-200 dark:bg-slate-800 rounded" />
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 p-6 flex items-start gap-3">
        <AlertCircle className="w-5 h-5 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
        <div>
          <h3 className="text-sm font-semibold text-red-900 dark:text-red-200">
            Could not look up that target
          </h3>
          <p className="mt-1 text-sm text-red-700 dark:text-red-300">{error}</p>
        </div>
      </div>
    );
  }

  if (!result) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-8">
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          Pick one to see how it works
        </h2>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Hunt any name, gaming tag, social handle, website, email, or IP address across social media, gaming, websites, and open-web reviews.
        </p>
        <div className="mt-5 grid grid-cols-1 sm:grid-cols-2 gap-3">
          {[
            {
              title: 'Hunt a Name & Its Sites',
              desc: 'Probes social networks, developer hubs, gaming networks & public directories directly in-app',
              target: 'mrbeast',
              type: 'username' as TargetType,
              icon: UserCheck,
            },
            {
              title: 'Inspect a Website',
              desc: 'Finds owner, servers, subdomains, social brand accounts & reviews',
              target: 'cloudflare.com',
              type: 'domain' as TargetType,
              icon: Globe,
            },
            {
              title: 'Look Up an Email',
              desc: 'Checks mail server, Gravatar profile, and linked web accounts',
              target: 'security@cloudflare.com',
              type: 'email' as TargetType,
              icon: Mail,
            },
            {
              title: 'Trace an IP Address',
              desc: 'Shows city, country, and internet company operating the server',
              target: '1.1.1.1',
              type: 'ip' as TargetType,
              icon: Shield,
            },
          ].map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.target}
                onClick={() => onPivot(item.target, item.type)}
                className="text-left p-4 rounded-xl border border-slate-200 dark:border-slate-800 hover:border-blue-500/60 bg-slate-50/60 dark:bg-slate-950/40 transition-colors flex items-center justify-between gap-4"
              >
                <div className="flex items-start gap-3 min-w-0">
                  <div className="p-2 rounded-lg bg-blue-500/10 text-blue-600 dark:text-blue-400 shrink-0">
                    <Icon className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {item.title}
                    </div>
                    <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      {item.desc}
                    </div>
                  </div>
                </div>
                <ArrowRight className="w-4 h-4 text-slate-400 shrink-0" />
              </button>
            );
          })}
        </div>
      </div>
    );
  }

  const foundAccounts =
    result.usernameChecks?.filter((c) => c.status === 'found' && c.matchConfidence !== 'uncorrelated') ?? [];
  const uncorrelatedAccounts =
    result.usernameChecks?.filter((c) => c.status === 'found' && c.matchConfidence === 'uncorrelated') ?? [];
  const unmatchedAccounts = result.usernameChecks?.filter((c) => c.status !== 'found') ?? [];
  const securityHeadersPassed =
    result.httpSurface?.securityHeaders.filter((h) => h.present).length ?? 0;
  const securityHeadersTotal = result.httpSurface?.securityHeaders.length ?? 0;

  const friendlyTypeNames: Record<TargetType, string> = {
    domain: 'Website',
    ip: 'IP Address',
    email: 'Email Address',
    username: 'Name / Handle',
    hash: 'File Fingerprint',
    url: 'Web Link',
    phone: 'Phone Number',
    mpesa: 'Financial Transaction',
    mac: 'MAC Address',
  };

  const showExecutiveBlock = dossierLens === 'all' || dossierLens === 'executive';
  const showThreatBlock = dossierLens === 'all' || dossierLens === 'threat';
  const showAccountsBlock = dossierLens === 'all' || dossierLens === 'accounts';
  const showNetworkBlock = dossierLens === 'all' || dossierLens === 'network';

  return (
    <div className="space-y-6">
      {/* Quick Intelligence Lens Switcher — instant focus without switching pages */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 text-xs">
          {(
            [
              ['all', 'All Intelligence'],
              ['executive', 'Identity & Assets'],
              ['threat', 'Threat Intel & IOCs'],
              ['accounts', 'Accounts & Meta'],
              ['network', 'Network & Geo'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setDossierLens(id)}
              className={`px-3 py-1.5 font-medium rounded-md transition-colors whitespace-nowrap ${
                dossierLens === id
                  ? 'bg-slate-900 dark:bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        {result.autonomousLog && result.autonomousLog.length > 0 && (
          <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
            Auto-Pilot · {result.autonomousLog.length} hops · {result.durationMs}ms
          </span>
        )}
      </div>

      {/* UNIFIED SUBJECT CASE FILE (ANSWER-FIRST EXECUTIVE DOSSIER) */}
      {result && (
        <section id="fact-sheet" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 lg:p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <div className="inline-flex items-center gap-2 text-[11px] font-mono uppercase tracking-wider text-blue-600 dark:text-blue-400 font-semibold">
                <span>FindMe Entity Dossier</span>
                <span>·</span>
                <span className="text-emerald-600 dark:text-emerald-400">
                  {result.executiveProfile?.confidenceGrade || 'A1 Grounded Intelligence'}
                </span>
              </div>
              <h1 className="mt-1.5 text-xl lg:text-2xl font-bold text-slate-900 dark:text-slate-100 flex flex-wrap items-center gap-2.5">
                <span>{result.executiveProfile?.fullName || result.target}</span>
                <span className="px-2 py-0.5 rounded-md text-xs font-mono font-semibold bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20">
                  {result.executiveProfile?.vitalStatus || (result.detectedType === 'username' ? 'Living / Active' : 'Active Entity')}
                </span>
                <span className="px-2 py-0.5 rounded-md text-xs font-mono font-normal bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                  {friendlyTypeNames[result.detectedType]}
                </span>
              </h1>
              {result.activeHints &&
                (result.activeHints.targetName ||
                  result.activeHints.preferredSite ||
                  result.activeHints.locationHint ||
                  result.activeHints.ipAddress ||
                  (result.activeHints.metaUsernames && result.activeHints.metaUsernames.length > 0)) && (
                <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-600 dark:text-slate-300">
                  <span className="text-slate-400">Scope Filters:</span>
                  {result.activeHints.targetName && (
                    <span className="px-2 py-0.5 rounded bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-500/20">
                      Name: {result.activeHints.targetName}
                    </span>
                  )}
                  {result.activeHints.ipAddress && (
                    <span className="px-2 py-0.5 rounded bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-500/20">
                      IP: {result.activeHints.ipAddress}
                    </span>
                  )}
                  {result.activeHints.metaUsernames && result.activeHints.metaUsernames.length > 0 && (
                    <span className="px-2 py-0.5 rounded bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-500/20">
                      Meta/Social: {result.activeHints.metaUsernames.join(', ')}
                    </span>
                  )}
                  {result.activeHints.preferredSite && (
                    <span className="px-2 py-0.5 rounded bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-500/20">
                      Site: {result.activeHints.preferredSite}
                    </span>
                  )}
                  {result.activeHints.locationHint && (
                    <span className="px-2 py-0.5 rounded bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-500/20">
                      Location: {result.activeHints.locationHint}
                    </span>
                  )}
                </div>
              )}
              <p className="mt-2 text-xs text-slate-600 dark:text-slate-400 max-w-3xl leading-relaxed">
                {result.executiveProfile?.executiveSummary ||
                  `Verified public intelligence dossier scoped strictly to ${result.target}.`}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {renderSaveButton(
                result.target,
                result.detectedType,
                `${friendlyTypeNames[result.detectedType]} Target`
              )}
              {onDownloadHtmlReport && (
                <button
                  type="button"
                  onClick={onDownloadHtmlReport}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700 whitespace-nowrap"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>Full Case File (.HTML / PDF)</span>
                </button>
              )}
              {onDownloadMarkdownReport && (
                <button
                  type="button"
                  onClick={onDownloadMarkdownReport}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>.MD</span>
                </button>
              )}
            </div>
          </div>

          {/* Clean Structured Fact Sheet Grid (Zero Fabricated Defaults) */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 space-y-1">
              <div className="text-slate-500 dark:text-slate-400 font-medium">Vital / Entity Status</div>
              <div className="font-semibold text-sm text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />
                <span>{result.executiveProfile?.vitalStatus || 'Active'}</span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {result.executiveProfile?.citizenshipOrOrigin
                  ? `Origin: ${result.executiveProfile.citizenshipOrOrigin}`
                  : `Type: ${friendlyTypeNames[result.detectedType]}`}
              </div>
            </div>

            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 space-y-1">
              <div className="text-slate-500 dark:text-slate-400 font-medium">Net Worth / Valuation</div>
              <div
                className="font-semibold text-sm text-slate-900 dark:text-slate-100 truncate"
                title={result.executiveProfile?.estimatedNetWorthOrHoldings || 'Not publicly disclosed'}
              >
                {result.executiveProfile?.estimatedNetWorthOrHoldings || 'Not publicly disclosed'}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {result.executiveProfile?.estimatedNetWorthOrHoldings
                  ? 'Public Filings & Wealth Index'
                  : 'Verified public filings only'}
              </div>
            </div>

            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 space-y-1">
              <div className="text-slate-500 dark:text-slate-400 font-medium">Verified Residence / Base</div>
              <div
                className="font-semibold text-sm text-slate-900 dark:text-slate-100 truncate"
                title={
                  result.executiveProfile?.primaryResidenceOrBase ||
                  result.profileLocations?.[0]?.resolvedAddress ||
                  result.profileLocations?.[0]?.locationText ||
                  'Not publicly disclosed'
                }
              >
                {result.executiveProfile?.primaryResidenceOrBase ||
                  result.profileLocations?.[0]?.resolvedAddress ||
                  result.profileLocations?.[0]?.locationText ||
                  (result.geoIp && result.detectedType !== 'username'
                    ? [result.geoIp.city, result.geoIp.country].filter(Boolean).join(', ') || 'Not publicly disclosed'
                    : 'Not publicly disclosed')}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {result.profileLocations?.[0]?.source || (result.geoIp && result.detectedType !== 'username' ? 'Network Routing / RDAP' : 'Public bio / registry only')}
              </div>
            </div>

            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 space-y-1">
              <div className="text-slate-500 dark:text-slate-400 font-medium">Verified Accounts</div>
              <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                {foundAccounts.length > 0
                  ? `${foundAccounts.length} Verified Profile${foundAccounts.length === 1 ? '' : 's'}`
                  : '0 Public Accounts Confirmed'}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {foundAccounts.map((a) => a.platform).slice(0, 3).join(', ') || 'No verified profiles'}
              </div>
            </div>
          </div>

          {/* Primary Roles & Enterprises */}
          {result.executiveProfile?.primaryRolesAndAffiliations && result.executiveProfile.primaryRolesAndAffiliations.length > 0 && (
            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-2 text-xs">
              <div className="font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-2">
                <Building2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                <span>Primary Roles, Enterprises &amp; Affiliations</span>
              </div>
              <div className="flex flex-wrap gap-2">
                {result.executiveProfile.primaryRolesAndAffiliations.map((role, rIdx) => (
                  <span
                    key={rIdx}
                    className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 shadow-xs"
                  >
                    <Check className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                    <span>{role}</span>
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Key Corporate Holdings & Linked Assets */}
          {result.executiveProfile?.keyHoldingsOrEnterprises && result.executiveProfile.keyHoldingsOrEnterprises.length > 0 && (
            <div id="holdings-assets" className="space-y-2 text-xs">
              <div className="font-semibold text-slate-800 dark:text-slate-200 flex items-center justify-between">
                <span className="flex items-center gap-2">
                  <CreditCard className="w-4 h-4 text-emerald-500" />
                  <span>Linked Holdings, Companies &amp; Public Assets</span>
                </span>
                <span className="text-[11px] text-slate-500">
                  {result.executiveProfile.keyHoldingsOrEnterprises.length} Linked
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {result.executiveProfile.keyHoldingsOrEnterprises.map((holding, hIdx) => (
                  <div
                    key={hIdx}
                    className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 flex flex-col justify-between gap-1"
                  >
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-slate-100 text-xs flex items-center justify-between gap-2">
                        <span className="truncate">{holding.name}</span>
                        {holding.url && (
                          <a
                            href={holding.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-blue-600 dark:text-blue-400 shrink-0"
                            aria-label={`Open ${holding.name} filing`}
                          >
                            <ArrowUpRight className="w-3.5 h-3.5" />
                          </a>
                        )}
                      </div>
                      <div className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5">
                        {holding.roleOrStake}
                      </div>
                    </div>
                    {holding.filingOrIdentifier && (
                      <div className="font-mono text-[10px] text-blue-600 dark:text-blue-400 font-medium">
                        {holding.filingOrIdentifier}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Subject Visuals + Target-Scoped Intelligence Telemetry (No Cross-Target Mixing) */}
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-2">
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Verified Target Visuals ({collectedPortraits.length})
              </div>
              {collectedPortraits.length > 0 ? (
                <div className="flex flex-wrap gap-2">
                  {collectedPortraits.slice(0, 4).map((p, idx) => (
                    <div key={`${p.url}-${idx}`} className="w-14 space-y-1">
                      <img
                        src={p.url}
                        alt={p.label}
                        referrerPolicy="no-referrer"
                        className="w-14 h-14 rounded-md object-cover border border-slate-200 dark:border-slate-700"
                      />
                      <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate" title={`${p.source}: ${p.label}`}>
                        {p.source}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  No public portrait found for this target.
                </div>
              )}
            </div>

            <div className="lg:col-span-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-1">
                <div className="text-slate-500 dark:text-slate-400">Target Isolation &amp; Assets</div>
                <div className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  {result.oracle?.businessAssets.length ?? 0} linked asset{(result.oracle?.businessAssets.length ?? 0) === 1 ? '' : 's'} · {result.entities.length} entities
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {collectiveIps.length > 0 ? `Resolved IP: ${collectiveIps.slice(0, 2).join(', ')}` : `Strictly scoped to ${result.target}`}
                </div>
              </div>

              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-1">
                <div className="text-slate-500 dark:text-slate-400">Threat &amp; Malware Feeds</div>
                <div
                  className={`font-mono font-semibold tabular-nums ${
                    (result.threatIntel?.matches.length ?? 0) > 0
                      ? 'text-red-600 dark:text-red-400'
                      : 'text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {(result.threatIntel?.matches.length ?? 0) > 0
                    ? `${result.threatIntel!.matches.length} Active IOC Hit${result.threatIntel!.matches.length === 1 ? '' : 's'}`
                    : `${result.threatIntel?.feedsChecked.filter((f) => f.status !== 'unavailable').length ?? 0} Feeds · Clean`}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {result.threatIntel?.matches[0]
                    ? `${result.threatIntel.matches[0].feedSource}: ${result.threatIntel.matches[0].malwareFamily || result.threatIntel.matches[0].threatType}`
                    : 'Feodo · ThreatFox · URLhaus · KEV'}
                </div>
              </div>

              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-1">
                <div className="text-slate-500 dark:text-slate-400">
                  {result.ipOsint ? 'Host Exposure (Shodan)' : 'Evidence Verification'}
                </div>
                <div className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  {result.ipOsint
                    ? `${result.ipOsint.openPorts.length} open port${result.ipOsint.openPorts.length === 1 ? '' : 's'} · ${result.ipOsint.vulns.length} CVE${result.ipOsint.vulns.length === 1 ? '' : 's'}`
                    : `${result.verity?.factsCount ?? 0} facts · ${result.verity?.assumptionsCount ?? 0} leads`}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {result.ipOsint?.openPorts.length
                    ? `Ports: ${result.ipOsint.openPorts.slice(0, 6).join(', ')}`
                    : result.ipOsint?.networkClassification || `Confidence: ${(result.verity?.overallConfidence ?? 'medium').toUpperCase()}`}
                </div>
              </div>

              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-1">
                <div className="text-slate-500 dark:text-slate-400">Public Safety &amp; Court Records</div>
                <div className="font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                  {result.publicRecords
                    ? (() => {
                        const matches = result.publicRecords.filter((r) => r.status === 'match').length;
                        return matches > 0
                          ? `${matches} public record match${matches === 1 ? '' : 'es'}`
                          : `${result.publicRecords.length} registries checked · Clear`;
                      })()
                    : 'Not applicable to this target type'}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  FBI · Interpol · CourtListener · Wikipedia
                </div>
              </div>
            </div>
          </div>

          {(masterIdentifiers.names.length > 0 ||
            masterIdentifiers.emails.length > 0 ||
            masterIdentifiers.phones.length > 0 ||
            masterIdentifiers.macs.length > 0 ||
            collectiveIps.length > 0 ||
            masterIdentifiers.locations.length > 0) && (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 pt-1 text-xs">
              {masterIdentifiers.names.length > 0 && (
                <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Connected Names ({masterIdentifiers.names.length})
                  </div>
                  <div className="mt-1 text-slate-800 dark:text-slate-200 font-medium truncate" title={masterIdentifiers.names.join(', ')}>
                    {masterIdentifiers.names.slice(0, 4).join(', ')}
                  </div>
                </div>
              )}
              {masterIdentifiers.emails.length > 0 && (
                <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Connected Emails ({masterIdentifiers.emails.length})
                  </div>
                  <div className="mt-1 font-mono text-slate-800 dark:text-slate-200 truncate" title={masterIdentifiers.emails.join(', ')}>
                    {masterIdentifiers.emails.slice(0, 3).join(', ')}
                  </div>
                </div>
              )}
              {masterIdentifiers.phones.length > 0 && (
                <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Connected Phones ({masterIdentifiers.phones.length})
                  </div>
                  <div className="mt-1 font-mono text-slate-800 dark:text-slate-200 truncate" title={masterIdentifiers.phones.join(', ')}>
                    {masterIdentifiers.phones.slice(0, 3).join(', ')}
                  </div>
                </div>
              )}
              {masterIdentifiers.macs.length > 0 && (
                <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Hardware MAC / BSSID ({masterIdentifiers.macs.length})
                  </div>
                  <div className="mt-1 font-mono text-slate-800 dark:text-slate-200 truncate" title={masterIdentifiers.macs.join(', ')}>
                    {masterIdentifiers.macs.slice(0, 3).join(', ')}
                  </div>
                </div>
              )}
              {collectiveIps.length > 0 && (
                <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Resolved &amp; Traced IPs ({collectiveIps.length})
                  </div>
                  <div className="mt-1 font-mono text-slate-800 dark:text-slate-200 truncate" title={collectiveIps.join(', ')}>
                    {collectiveIps.slice(0, 4).join(', ')}
                  </div>
                </div>
              )}
              {masterIdentifiers.locations.length > 0 && (
                <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Locations &amp; Coordinates ({masterIdentifiers.locations.length})
                  </div>
                  <div className="mt-1 text-slate-800 dark:text-slate-200 truncate" title={masterIdentifiers.locations.join(' | ')}>
                    {masterIdentifiers.locations.slice(0, 3).join(' · ')}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Public Safety, Court & Open Registry Check Details */}
          {result.publicRecords && result.publicRecords.length > 0 && (
            <div className="space-y-2 pt-1">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Public Safety, Court &amp; Open Registry Checks ({result.publicRecords.length})
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40">
                {result.publicRecords.map((rec, idx) => (
                  <div key={`${rec.source}-${idx}`} className="p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                    <div className="flex items-center gap-3 min-w-0 flex-1">
                      {rec.imageUrl && (
                        <img
                          src={rec.imageUrl}
                          alt={rec.title}
                          referrerPolicy="no-referrer"
                          className="w-10 h-10 rounded-md object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                        />
                      )}
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">{rec.source}</span>
                          <span className="text-slate-400">·</span>
                          <span
                            className={`font-mono font-semibold uppercase text-[11px] ${
                              rec.status === 'match'
                                ? 'text-red-600 dark:text-red-400'
                                : rec.status === 'clear'
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-slate-500 dark:text-slate-400'
                            }`}
                          >
                            {rec.status}
                          </span>
                          <span className="text-slate-400">·</span>
                          <span className="text-slate-500 dark:text-slate-400">{rec.category}</span>
                        </div>
                        <div className="mt-0.5 text-slate-800 dark:text-slate-200 font-medium truncate">
                          {rec.title}
                        </div>
                        {rec.summary && (
                          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 line-clamp-2">
                            {rec.summary}
                          </div>
                        )}
                      </div>
                    </div>
                    <a
                      href={rec.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                    >
                      <span>Source</span>
                      <ArrowUpRight className="w-3 h-3" />
                    </a>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {/* INTEGRATED FACE & PHOTO SEARCH CORRELATION */}
      {showExecutiveBlock && result.faceIntel && (
        <section id="face-intel" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-2.5">
              <FileImage className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Integrated Face &amp; Visual Subject Correlation
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {result.faceIntel.summary}
                </p>
              </div>
            </div>
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
              pHash: {result.faceIntel.visualPerceptualHash || 'N/A'}
            </span>
          </div>

          {(result.faceIntel.exifLocation || result.faceIntel.deviceClues.length > 0) && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                {result.faceIntel.exifLocation && (
                  <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                    <div className="font-medium text-slate-500 dark:text-slate-400">Photo EXIF / Visual Location Clue</div>
                    <div className="mt-0.5 font-semibold text-slate-900 dark:text-slate-100">
                      {result.faceIntel.exifLocation.label}
                    </div>
                  </div>
                )}
                {result.faceIntel.deviceClues.length > 0 && (
                  <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                    <div className="font-medium text-slate-500 dark:text-slate-400">Camera / Device Telemetry</div>
                    <div className="mt-0.5 font-mono text-slate-900 dark:text-slate-100">
                      {result.faceIntel.deviceClues.join(' · ')}
                    </div>
                  </div>
                )}
              </div>
              {typeof result.faceIntel.exifLocation?.lat === 'number' &&
                typeof result.faceIntel.exifLocation?.lng === 'number' && (
                  <OpenSourceMap
                    isDark={isDark}
                    zoom={14}
                    heightClass="h-64"
                    caption={`Photo EXIF GPS Location · ${result.faceIntel.exifLocation.label}`}
                    markers={[
                      {
                        id: 'face-exif-gps',
                        title: 'Uploaded Photo EXIF GPS',
                        subtitle: result.faceIntel.exifLocation.label,
                        kind: 'exif',
                        lat: result.faceIntel.exifLocation.lat,
                        lng: result.faceIntel.exifLocation.lng,
                      },
                    ]}
                  />
                )}
            </div>
          )}

          {result.faceIntel.faces.map((face) => (
            <div key={face.id} className="space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {face.label} ({face.confidence} confidence)
                </span>
                {face.attributes?.features && face.attributes.features.length > 0 && (
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    {face.attributes.features.slice(0, 4).join(' · ')}
                  </span>
                )}
              </div>
              {face.pulledResults && face.pulledResults.length > 0 && (
                <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800">
                  {face.pulledResults.slice(0, 6).map((m, mIdx) => (
                    <div key={`${m.url}-${mIdx}`} className="p-2.5 flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                          {m.title}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          {m.source}{m.snippet ? ` · ${m.snippet}` : ''}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        {m.pivotTarget && (
                          <button
                            type="button"
                            onClick={() => onPivot(m.pivotTarget!, m.pivotType)}
                            className="px-2 py-1 text-[11px] font-medium rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                          >
                            Pivot
                          </button>
                        )}
                        <a
                          href={m.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-blue-600 dark:text-blue-400 hover:underline inline-flex items-center gap-1"
                        >
                          <span>Open</span>
                          <ArrowUpRight className="w-3 h-3" />
                        </a>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </section>
      )}

      {/* LIVE THREAT INTELLIGENCE & MALWARE REPOSITORY CORRELATION */}
      {showThreatBlock && result.threatIntel && (
        <section id="threat-intel" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-start gap-2.5">
              {result.threatIntel.matches.length > 0 ? (
                <ShieldAlert className="w-5 h-5 text-red-500 shrink-0 mt-0.5" />
              ) : (
                <ShieldCheck className="w-5 h-5 text-emerald-500 shrink-0 mt-0.5" />
              )}
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Live Threat Intelligence &amp; Malware Repository Correlation
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  Correlated {result.threatIntel.correlatedIocs.length} target IOC(s) against {result.threatIntel.feedsChecked.filter((f) => f.status !== 'unavailable').length} live public malware feeds (Feodo C2, ThreatFox, URLhaus, MalwareBazaar, CISA KEV, Spamhaus DROP, Blocklist.de, Tor).
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <span
                className={`px-2.5 py-1 text-xs font-mono font-bold rounded-md border tabular-nums ${
                  result.threatIntel.matches.length > 0
                    ? 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30'
                    : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30'
                }`}
              >
                {result.threatIntel.matches.length > 0
                  ? `${result.threatIntel.matches.length} Malware / KEV Hit(s)`
                  : '0 Active Malware Hits'}
              </span>
              {onOpenThreatFeeds && (
                <button
                  type="button"
                  onClick={onOpenThreatFeeds}
                  className="px-3 py-1 text-xs font-semibold rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  Open Threat Feeds
                </button>
              )}
            </div>
          </div>

          {result.threatIntel.matches.length > 0 ? (
            <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-red-200 dark:border-red-900/50 bg-red-50/30 dark:bg-red-950/10">
              {result.threatIntel.matches.map((m, idx) => (
                <div key={`${m.feedSource}-${m.ioc}-${idx}`} className="p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="px-1.5 py-0.5 rounded border border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400 font-mono text-[10px] font-bold uppercase">
                        {m.severity}
                      </span>
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                        {m.ioc}
                      </span>
                      <span className="text-slate-400">·</span>
                      <span className="font-medium text-red-600 dark:text-red-400">
                        {m.malwareFamily || m.threatType}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-slate-700 dark:text-slate-300">{m.feedSource}</span>
                      <span>·</span>
                      <span>{m.threatType}</span>
                      <span>·</span>
                      <span className="font-mono tabular-nums">Confidence {m.confidence}%</span>
                    </div>
                    {m.details && <div className="text-[11px] text-slate-500 dark:text-slate-400">{m.details}</div>}
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {renderSaveButton(m.ioc, m.iocType === 'ip' ? 'ip' : m.iocType === 'hash' ? 'hash' : 'domain', `${m.feedSource} Threat IOC`)}
                    {m.referenceUrl && (
                      <a
                        href={m.referenceUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded border border-slate-200 dark:border-slate-700 text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <span>Record</span>
                        <ArrowUpRight className="w-3 h-3" />
                      </a>
                    )}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
              {result.threatIntel.feedsChecked.map((feed) => (
                <div
                  key={feed.source}
                  className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 flex items-center justify-between gap-2"
                >
                  <span className="font-medium text-slate-700 dark:text-slate-300 truncate">{feed.source}</span>
                  <span
                    className={`font-mono uppercase font-semibold shrink-0 ${
                      feed.status === 'unavailable'
                        ? 'text-slate-400'
                        : 'text-emerald-600 dark:text-emerald-400'
                    }`}
                  >
                    {feed.status === 'unavailable' ? 'N/A' : 'Clean'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* AUTONOMOUS EXECUTION HOPS */}
      {(dossierLens === 'all' || showThreatBlock || showExecutiveBlock) && result.autonomousLog && result.autonomousLog.length > 0 && (
        <section id="autonomous-log" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-3">
          <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-2">
              <Cpu className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Autonomous Pipeline Trace ({result.autonomousLog.length} Hops)
              </h3>
            </div>
            <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
              {result.durationMs}ms total
            </span>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 text-xs">
            {result.autonomousLog.map((step) => (
              <div key={step.hop} className="p-3 flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold text-blue-600 dark:text-blue-400 tabular-nums">
                      HOP {step.hop}
                    </span>
                    <span className="font-semibold text-slate-900 dark:text-slate-100">{step.action}</span>
                    <span className="text-slate-400">·</span>
                    <span className="font-mono text-slate-600 dark:text-slate-300 truncate max-w-xs">
                      {step.target}
                    </span>
                  </div>
                  <div className="text-slate-600 dark:text-slate-400">{step.findings}</div>
                </div>
                <span
                  className={`font-mono text-[10px] font-semibold uppercase px-2 py-0.5 rounded border shrink-0 ${
                    step.outcome === 'resolved'
                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                      : 'border-slate-300 dark:border-slate-700 text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {step.outcome.replace(/_/g, ' ')}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Enterprise Threat Score & Multi-Hop Correlation Engine */}
      {showThreatBlock && result.threatAssessment && (
        <section id="threat-telemetry" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Shield className={`w-5 h-5 ${
                result.threatAssessment.threatLevel === 'Critical' || result.threatAssessment.threatLevel === 'High'
                  ? 'text-red-500'
                  : result.threatAssessment.threatLevel === 'Medium'
                    ? 'text-amber-500'
                    : 'text-emerald-500'
              }`} />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Autonomous Trust &amp; Threat Score (Enterprise API Engine)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Continuous multi-factor telemetry score &amp; automated action recommendation.
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className={`px-2.5 py-1 text-xs font-mono font-bold rounded-lg ${
                result.threatAssessment.threatLevel === 'Critical' || result.threatAssessment.threatLevel === 'High'
                  ? 'bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/20'
                  : result.threatAssessment.threatLevel === 'Medium'
                    ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/20'
                    : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20'
              }`}>
                Risk {result.threatAssessment.riskScore}/100 · {result.threatAssessment.threatLevel}
              </span>
              <span className="px-2.5 py-1 text-xs font-mono rounded-lg bg-blue-500/10 text-blue-600 dark:text-blue-400 border border-blue-500/20">
                Bot Prob: {result.threatAssessment.botProbability}%
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40 space-y-1.5">
              <div className="font-semibold text-slate-800 dark:text-slate-200">
                Key Telemetry Indicators ({result.threatAssessment.indicators.length})
              </div>
              <ul className="space-y-1 text-slate-600 dark:text-slate-300 list-disc list-inside">
                {result.threatAssessment.indicators.map((ind, i) => (
                  <li key={i}>{ind}</li>
                ))}
              </ul>
            </div>

            <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40 space-y-1.5 flex flex-col justify-between">
              <div>
                <div className="font-semibold text-slate-800 dark:text-slate-200">
                  Autonomous Takedown / Defense Action
                </div>
                <div className="mt-1 font-mono font-medium text-blue-600 dark:text-blue-400">
                  {result.threatAssessment.autonomousActionRecommended}
                </div>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 pt-2 border-t border-slate-200 dark:border-slate-800">
                Multi-Hop Correlation Nodes: <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">{result.multiHopGraph?.nodes.length ?? 0} entities linked</span>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* VERITY: CONTRADICTION DETECTION, SOURCE RELIABILITY & FACTS VS ASSUMPTIONS */}
      {(showThreatBlock || showExecutiveBlock) && result.verity && (
        <section id="verity-facts" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-start gap-2.5">
              <Scale className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Verity Verification Engine — Facts vs. Assumptions &amp; Contradictions
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Grades each source (A1–D4), cross-checks multi-provider telemetry for conflicts, and separates verified observations from working leads.
                </p>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-950/70 text-xs">
              {(
                [
                  ['all', `All (${result.verity.claims.length})`],
                  ['fact', `Facts (${result.verity.factsCount})`],
                  [
                    'corroborated',
                    `Corroborated (${result.verity.claims.filter((c) => c.classification === 'corroborated').length})`,
                  ],
                  ['assumption', `Assumptions (${result.verity.assumptionsCount})`],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setVerityFilter(id)}
                  className={`px-2.5 py-1 font-medium rounded-md transition-colors tabular-nums ${
                    verityFilter === id
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {result.verity.contradictions.length > 0 ? (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-amber-700 dark:text-amber-300 flex items-center gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>Detected Contradictions &amp; Telemetry Conflicts ({result.verity.contradictions.length})</span>
              </div>
              <div className="divide-y divide-amber-200/70 dark:divide-amber-900/50 rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50/60 dark:bg-amber-950/20 text-xs">
                {result.verity.contradictions.map((c) => (
                  <div key={c.id} className="p-3 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {c.title}
                      </span>
                      <span className="font-mono text-[11px] uppercase font-semibold text-amber-700 dark:text-amber-300">
                        {c.severity} severity
                      </span>
                    </div>
                    <p className="text-slate-700 dark:text-slate-300">{c.description}</p>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                      {c.sourceA}: {c.valueA} · vs · {c.sourceB}: {c.valueB}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="p-3 rounded-lg border border-emerald-200 dark:border-emerald-900/50 bg-emerald-50/50 dark:bg-emerald-950/20 text-xs text-emerald-800 dark:text-emerald-300 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>No cross-source contradictions detected across queried providers for {result.target}.</span>
            </div>
          )}

          {filteredVerityClaims.length > 0 && (
            <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/50 text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-3 font-medium">Classification</th>
                    <th className="py-2.5 px-3 font-medium">Statement</th>
                    <th className="py-2.5 px-3 font-medium">Source</th>
                    <th className="py-2.5 px-3 font-medium text-right">Tier</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {filteredVerityClaims.slice(0, 18).map((claim) => (
                    <tr key={claim.id} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/30">
                      <td className="py-2.5 px-3 whitespace-nowrap font-mono font-semibold uppercase">
                        <span
                          className={
                            claim.classification === 'fact'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : claim.classification === 'corroborated'
                                ? 'text-blue-600 dark:text-blue-400'
                                : 'text-amber-600 dark:text-amber-400'
                          }
                        >
                          {claim.classification}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-slate-900 dark:text-slate-100">
                        {claim.statement}
                      </td>
                      <td className="py-2.5 px-3 text-slate-600 dark:text-slate-300">
                        <span className="font-medium text-slate-800 dark:text-slate-200">{claim.source}</span>
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono font-semibold text-slate-700 dark:text-slate-300 tabular-nums">
                        {claim.reliabilityTier}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {result.verity.sourceReliability.length > 0 && (
            <div className="pt-1">
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-2">
                Source Reliability Grading (A1 Highest Authority → D4 Unverified Hint)
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-xs">
                {result.verity.sourceReliability.map((s) => (
                  <div
                    key={s.source}
                    className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {s.source}
                      </span>
                      <span className="font-mono font-bold text-blue-600 dark:text-blue-400 shrink-0">
                        {s.tier}
                      </span>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 line-clamp-2">
                      {s.tierLabel} · {s.recordCount} record{s.recordCount === 1 ? '' : 's'}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {/* ORACLE: GAP ANALYSIS, SOURCE-BACKED EXPLANATIONS & PEOPLE ↔ BUSINESSES ↔ ASSETS */}
      {showExecutiveBlock && result.oracle && (
        <section id="oracle-assets" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-start gap-2.5">
              <Sparkles className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Oracle Synthesis — Information Gaps, Source-Backed Brief &amp; Business/Asset Links
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Highlights missing evidence, attaches authoritative source citations, and links subjects to legal organizations, SEC filings, and infrastructure assets.
                </p>
              </div>
            </div>
            {onOpenHelperTab && (
              <button
                type="button"
                onClick={() => onOpenHelperTab('crypto')}
                className="px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                Open Encrypted File Decoder
              </button>
            )}
          </div>

          <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs text-slate-700 dark:text-slate-200 leading-relaxed">
            {result.oracle.summary}
          </div>

          {result.oracle.explanations.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Source-Backed Explanations &amp; Grounded Citations
              </div>
              <div className="space-y-2">
                {result.oracle.explanations.map((exp, idx) => (
                  <div
                    key={idx}
                    className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 text-xs space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {exp.title}
                      </span>
                      <span className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                        {exp.verificationStatus.replace(/_/g, ' ')}
                      </span>
                    </div>
                    <p className="text-slate-700 dark:text-slate-300 leading-relaxed whitespace-pre-line">
                      {exp.statement}
                    </p>
                    {exp.citations.length > 0 && (
                      <div className="flex flex-wrap gap-2 pt-1">
                        {exp.citations.slice(0, 6).map((src, sIdx) =>
                          src.url ? (
                            <a
                              key={`${src.url}-${sIdx}`}
                              href={src.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline"
                            >
                              <span className="truncate max-w-[200px]">{src.label}</span>
                              <ArrowUpRight className="w-3 h-3 shrink-0" />
                            </a>
                          ) : (
                            <span
                              key={`${src.label}-${sIdx}`}
                              className="inline-flex items-center px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] text-slate-600 dark:text-slate-300"
                            >
                              {src.label}
                            </span>
                          )
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {result.oracle.gaps.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                <Lightbulb className="w-3.5 h-3.5 text-amber-500" />
                <span>Detected Information Gaps &amp; Recommended Next Steps ({result.oracle.gaps.length})</span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                {result.oracle.gaps.map((gap) => (
                  <div
                    key={gap.id}
                    className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 flex flex-col justify-between gap-2"
                  >
                    <div className="space-y-1">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">{gap.area}</div>
                      <p className="text-slate-600 dark:text-slate-300">{gap.description}</p>
                      <p className="text-[11px] text-blue-700 dark:text-blue-300">
                        Next: {gap.recommendedAction}
                      </p>
                    </div>
                    {gap.suggestedTarget && (
                      <div>
                        <button
                          type="button"
                          onClick={() => onPivot(gap.suggestedTarget!, gap.suggestedType)}
                          className="px-2.5 py-1 text-[11px] font-semibold rounded bg-blue-600 text-white hover:bg-blue-700"
                        >
                          Pivot to {gap.suggestedTarget}
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {result.oracle.businessAssets.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                <Building2 className="w-3.5 h-3.5 text-blue-500" />
                <span>Connected Businesses, Corporate Entities &amp; Assets ({result.oracle.businessAssets.length})</span>
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/40 dark:bg-slate-950/30 text-xs">
                {result.oracle.businessAssets.map((ba) => (
                  <div key={ba.id} className="p-3 flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{ba.name}</span>
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 uppercase">
                          {ba.assetType.replace(/_/g, ' ')}
                        </span>
                        {ba.identifier && (
                          <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                            ID: {ba.identifier}
                          </span>
                        )}
                      </div>
                      <div className="text-slate-600 dark:text-slate-300">
                        {ba.roleOrRelation} · Source: {ba.source}
                        {ba.jurisdiction ? ` · ${ba.jurisdiction}` : ''}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {ba.evidenceUrl && (
                        <a
                          href={ba.evidenceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <span>Registry</span>
                          <ArrowUpRight className="w-3 h-3" />
                        </a>
                      )}
                      {renderSaveButton(
                        ba.identifier ? `${ba.name} (${ba.identifier})` : ba.name,
                        'entity',
                        `${ba.assetType} (${ba.source})`
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {/* INLINE NEXUS ENTITY & ASSET RELATIONSHIP GRAPH (SCOPED STRICTLY TO THIS TARGET) */}
      {(showExecutiveBlock || showNetworkBlock) && (
        <section id="nexus-graph" className="space-y-2">
          <div className="flex items-center justify-between px-1">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-700 dark:text-slate-300">
              <Share2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              <span>Inline Entity &amp; Asset Graph (Single-Target View)</span>
            </div>
            <span className="text-[11px] text-slate-500 dark:text-slate-400">
              Isolated from prior searches
            </span>
          </div>
          <EntityGraphView
            result={result}
            embedded
            customLinks={customLinks}
            onAddCustomLink={onAddCustomLink ?? (() => {})}
            onPivot={onPivot}
            onPinObservable={onPinObservable}
            pinnedValues={pinnedValues}
          />
        </section>
      )}

      {/* CHRONOS: EVENT TIMELINE RECONSTRUCTION & CROSS-SESSION STATE DRIFT */}
      {(showExecutiveBlock || showNetworkBlock) && ((result.chronos && result.chronos.length > 0) || chronosDrift) && (
        <section id="chronos-timeline" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-start gap-2.5">
              <Clock className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Chronos Timeline Reconstruction &amp; Information Change Tracker ({result.chronos?.length ?? 0} milestones)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Chronological history from RDAP registration, TLS certificate transparency logs, Wayback Machine archives, account creation dates, and live session snapshots.
                </p>
              </div>
            </div>
          </div>

          {chronosDrift && (
            <div className="p-3.5 rounded-lg border border-blue-200 dark:border-blue-900/60 bg-blue-50/60 dark:bg-blue-950/20 text-xs space-y-2">
              <div className="flex items-center gap-2 font-semibold text-blue-900 dark:text-blue-200">
                <GitCompare className="w-4 h-4" />
                <span>
                  Session Drift vs. Previous Snapshot ({chronosDrift.previousTimestamp.slice(0, 19).replace('T', ' ')} UTC)
                </span>
              </div>
              {chronosDrift.changes.length === 0 ? (
                <p className="text-slate-600 dark:text-slate-300">
                  No structural changes observed since the earlier scan of {result.target} in this session.
                </p>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {chronosDrift.changes.map((ch) => (
                    <div key={ch.field} className="p-2 rounded border border-blue-200/70 dark:border-blue-800/50 bg-white/80 dark:bg-slate-900/70">
                      <div className="font-semibold text-slate-800 dark:text-slate-200">{ch.field}</div>
                      <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {ch.previous} → <span className="text-blue-600 dark:text-blue-400 font-semibold">{ch.current}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {result.chronos && result.chronos.length > 0 && (
            <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/40 dark:bg-slate-950/30">
              {result.chronos.map((ev) => (
                <div key={ev.id} className="p-3 flex flex-wrap items-start justify-between gap-3 text-xs">
                  <div className="flex items-start gap-3 min-w-0 flex-1">
                    <span className="font-mono font-semibold text-slate-700 dark:text-slate-300 tabular-nums shrink-0 w-24">
                      {ev.timestamp.slice(0, 10)}
                    </span>
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{ev.title}</span>
                        <span className="font-mono text-[10px] uppercase text-slate-500 dark:text-slate-400">
                          {ev.category} · {ev.source}
                        </span>
                      </div>
                      <div className="text-slate-600 dark:text-slate-300">{ev.description}</div>
                    </div>
                  </div>
                  {ev.evidenceUrl && (
                    <a
                      href={ev.evidenceUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                    >
                      <span>Archive</span>
                      <ArrowUpRight className="w-3 h-3" />
                    </a>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* FINANCIAL INTELLIGENCE & TRANSACTION FORENSICS */}
      {showExecutiveBlock && result.transactionIntel && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <CreditCard className="w-5 h-5 text-emerald-500" />
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                  <span>{result.transactionIntel.provider} Transaction Intelligence</span>
                  <span className="px-2 py-0.5 text-xs font-mono font-medium rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
                    {result.transactionIntel.provider}
                  </span>
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Transaction integrity, counterparty verification, and public directory correlation
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(result.transactionIntel!.transactionCode);
                  setCopiedTxCode(true);
                  setTimeout(() => setCopiedTxCode(false), 2000);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                title="Copy Transaction Reference Code"
              >
                {copiedTxCode ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedTxCode ? 'Copied Ref' : 'Copy Ref'}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  onPinObservable({
                    value: result.transactionIntel!.transactionCode,
                    type: 'financial',
                    relation: `${result.transactionIntel!.provider} Reference`,
                    sourceTarget: result.target,
                    note: `Amount: ${result.transactionIntel!.amount ?? 'N/A'} · Sender: ${result.transactionIntel!.senderName ?? 'N/A'}`,
                  });
                }}
                disabled={pinnedValues.has(result.transactionIntel.transactionCode)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg transition-colors ${
                  pinnedValues.has(result.transactionIntel.transactionCode)
                    ? 'border border-emerald-500/30 text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 cursor-default'
                    : 'border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                }`}
              >
                <Bookmark className="w-3.5 h-3.5" />
                <span>{pinnedValues.has(result.transactionIntel.transactionCode) ? 'Pinned' : 'Pin to Dossier'}</span>
              </button>
            </div>
          </div>

          {/* Key Parameters Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-sm">
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200/60 dark:border-slate-800/60 space-y-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">Transaction Reference / TXID</div>
              <div className="font-mono font-bold text-slate-900 dark:text-slate-100 break-all select-all">
                {result.transactionIntel.transactionCode}
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200/60 dark:border-slate-800/60 space-y-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">Amount / Value</div>
              <div className="font-semibold text-lg text-emerald-600 dark:text-emerald-400">
                {result.transactionIntel.amount || 'Not explicitly stated'}
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200/60 dark:border-slate-800/60 space-y-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">Sender Party</div>
              <div className="font-medium text-slate-900 dark:text-slate-100 flex items-center justify-between gap-1">
                <span className="truncate">{result.transactionIntel.senderName || 'Anonymous / Unspecified'}</span>
                {result.transactionIntel.senderName && (
                  <button
                    type="button"
                    onClick={() => onPivot(result.transactionIntel!.senderName!, 'username')}
                    className="text-xs text-blue-600 dark:text-blue-400 hover:underline shrink-0 font-medium"
                  >
                    Pivot
                  </button>
                )}
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200/60 dark:border-slate-800/60 space-y-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">Recipient Party</div>
              <div className="font-medium text-slate-900 dark:text-slate-100 flex items-center justify-between gap-1">
                <span className="truncate">{result.transactionIntel.recipientName || 'Anonymous / Unspecified'}</span>
                {result.transactionIntel.recipientName && (
                  <button
                    type="button"
                    onClick={() => onPivot(result.transactionIntel!.recipientName!, 'username')}
                    className="text-xs text-blue-600 dark:text-blue-400 hover:underline shrink-0 font-medium"
                  >
                    Pivot
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Contact Phone & Carrier Information */}
          {result.transactionIntel.senderPhone && (
            <div className="p-3.5 rounded-lg bg-slate-50/70 dark:bg-slate-950/40 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-2">
                <Phone className="w-4 h-4 text-slate-400" />
                <span className="text-slate-500 dark:text-slate-400">Linked Contact Phone:</span>
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {result.transactionIntel.senderPhone}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onPivot(result.transactionIntel!.senderPhone!, 'phone')}
                  className="px-2.5 py-1 text-xs font-medium rounded border border-blue-500/30 text-blue-600 dark:text-blue-400 hover:bg-blue-500/10 transition-colors"
                >
                  Investigate Phone Number
                </button>
              </div>
            </div>
          )}

          {/* Legal Compliance & Public Directory Registries */}
          <div className="space-y-2 pt-1">
            <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
              Verified Legal Lookup &amp; Carrier Registries
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {result.transactionIntel.legalLookupLinks.map((lk, idx) => (
                <a
                  key={idx}
                  href={lk.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center justify-between p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700 text-xs text-slate-700 dark:text-slate-200 transition-colors"
                >
                  <span className="truncate font-medium">{lk.label}</span>
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 shrink-0 ml-1.5" />
                </a>
              ))}
            </div>
          </div>

          {/* Expandable Raw Message Inspector */}
          <div className="pt-2 border-t border-slate-100 dark:border-slate-800/80">
            <button
              type="button"
              onClick={() => setShowRawTxMemo(!showRawTxMemo)}
              className="flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
            >
              {showRawTxMemo ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              <span>{showRawTxMemo ? 'Hide Raw Transaction Memo' : 'View Raw Transaction Memo'}</span>
            </button>
            {showRawTxMemo && (
              <pre className="mt-2 p-3 rounded-lg bg-slate-900 text-slate-100 text-[11px] font-mono whitespace-pre-wrap break-all leading-relaxed border border-slate-800">
                {result.transactionIntel.rawMessage}
              </pre>
            )}
          </div>
        </section>
      )}

      {/* OWNER, LOCATION & HISTORY (DOMAIN / IP / URL / EMAIL) */}
      {(showNetworkBlock || showExecutiveBlock) && (result.rdap || result.geoIp || result.wayback?.available) && (
        <section
          id={result.detectedType === 'username' ? 'infra-location' : 'location-hq'}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Owner, Server Location &amp; History
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Public registration (RDAP), network operator, and archived snapshots
              </p>
            </div>
            {result.wayback?.available && result.wayback.snapshotUrl && (
              <a
                href={result.wayback.snapshotUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <span>View Archive Snapshot</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </a>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-sm">
            {result.rdap && (
              <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950/50 space-y-1">
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  {result.rdap.cidr ? 'Network Block (CIDR)' : 'Registered With'}
                </div>
                <div className="font-semibold text-slate-900 dark:text-slate-100 break-words">
                  {result.rdap.cidr || result.rdap.registrar || result.rdap.name || 'Listed in RDAP'}
                </div>
                {(result.rdap.createdAt || result.rdap.expiresAt) && (
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    {result.rdap.createdAt ? `Created ${result.rdap.createdAt.slice(0, 10)}` : ''}
                    {result.rdap.createdAt && result.rdap.expiresAt ? ' · ' : ''}
                    {result.rdap.expiresAt ? `Expires ${result.rdap.expiresAt.slice(0, 10)}` : ''}
                  </div>
                )}
              </div>
            )}

            {result.geoIp && (
              <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950/50 space-y-1">
                <div className="text-xs text-slate-500 dark:text-slate-400">Host Location</div>
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {[result.geoIp.city, result.geoIp.region, result.geoIp.country].filter(Boolean).join(', ') || 'Public Network'}
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                  {result.geoIp.ip}
                  {result.geoIp.timezone ? ` · ${result.geoIp.timezone}` : ''}
                </div>
              </div>
            )}

            {(result.geoIp?.org || result.geoIp?.isp || result.geoIp?.reverseDns || (result.rdap?.nameservers && result.rdap.nameservers.length > 0)) && (
              <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950/50 space-y-1">
                <div className="text-xs text-slate-500 dark:text-slate-400">Network / Name Servers</div>
                <div className="font-semibold text-slate-900 dark:text-slate-100 break-words">
                  {result.geoIp?.org || result.geoIp?.isp || result.rdap?.nameservers?.[0] || '—'}
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400 font-mono break-all">
                  {result.geoIp?.reverseDns
                    ? `PTR: ${result.geoIp.reverseDns}`
                    : result.rdap?.nameservers?.slice(0, 2).join(', ')}
                </div>
              </div>
            )}
          </div>

          {result.detectedType !== 'mac' && result.geoIp?.latitude !== undefined && result.geoIp?.longitude !== undefined && (
            <div className="space-y-2">
              <OpenSourceMap
                isDark={isDark}
                zoom={result.detectedType === 'ip' ? 10 : 8}
                caption={`${
                  result.detectedType === 'email'
                    ? 'Mail Server Infrastructure Location'
                    : 'Approximate Public Network Location'
                } · ${result.geoIp.ip}${
                  result.geoIp.city || result.geoIp.country
                    ? ` (${[result.geoIp.city, result.geoIp.country].filter(Boolean).join(', ')})`
                    : ''
                }`}
                markers={[
                  {
                    id: `geoip-${result.geoIp.ip}`,
                    title: result.geoIp.ip,
                    subtitle: [
                      result.geoIp.org ?? result.geoIp.isp,
                      [result.geoIp.city, result.geoIp.region, result.geoIp.country]
                        .filter(Boolean)
                        .join(', '),
                    ]
                      .filter(Boolean)
                      .join(' · ') || 'Public network location',
                    kind: 'ip',
                    lat: result.geoIp.latitude,
                    lng: result.geoIp.longitude,
                    timestamp: result.geoIp.updatedAt || result.timestamp,
                    provider:
                      result.geoIp.attribution || 'IPWhois / IPinfo Public GeoIP (Open-Source Attribution)',
                    metadata: {
                      ip: result.geoIp.ip,
                      resolvedHost: result.geoIp.resolvedHost,
                      isp_org: result.geoIp.org ?? result.geoIp.isp,
                    },
                  },
                ]}
              />
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Passive OSINT note: Public IP geolocation reflects approximate ISP, data center, or regional routing infrastructure — never private device GPS.
              </p>
            </div>
          )}

          {result.ipOsint && (
            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 dark:text-slate-400">Network Classification</div>
                  <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                    {result.ipOsint.networkClassification}
                  </div>
                  {result.ipOsint.bgpPrefix && (
                    <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      BGP Prefix: {result.ipOsint.bgpPrefix}
                    </div>
                  )}
                </div>

                <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 dark:text-slate-400">
                    Open Ports (Shodan InternetDB)
                  </div>
                  <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {result.ipOsint.openPorts.length > 0
                      ? result.ipOsint.openPorts.join(', ')
                      : 'No public ports indexed'}
                  </div>
                  {result.ipOsint.tags.length > 0 && (
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Tags: {result.ipOsint.tags.join(', ')}
                    </div>
                  )}
                </div>

                <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500 dark:text-slate-400">Hostnames &amp; Exposure</div>
                  <div className="mt-1 font-mono text-slate-900 dark:text-slate-100 truncate">
                    {result.ipOsint.hostnames[0] || result.geoIp?.reverseDns || 'No PTR hostname'}
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    {result.ipOsint.vulns.length > 0
                      ? `${result.ipOsint.vulns.length} CVE(s): ${result.ipOsint.vulns.slice(0, 3).join(', ')}`
                      : result.ipOsint.cpes.length > 0
                        ? result.ipOsint.cpes.slice(0, 2).join(', ')
                        : '0 known CVEs in InternetDB'}
                  </div>
                </div>
              </div>

              {result.ipOsint.locatorSources.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Cross-Verified IP Locator Databases ({result.ipOsint.locatorSources.length})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
                    {result.ipOsint.locatorSources.map((src) => (
                      <div
                        key={src.provider}
                        className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40"
                      >
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          {src.provider}
                        </div>
                        <div className="mt-0.5 text-slate-600 dark:text-slate-300">
                          {[src.city, src.region, src.country, src.postal].filter(Boolean).join(', ') || 'Location unavailable'}
                        </div>
                        {src.org && (
                          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                            {src.org}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="space-y-2">
                <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Run {result.ipOsint.ip} Through Legal IP Locators &amp; Threat Tools
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2 text-xs">
                  {result.ipOsint.legalToolLinks.map((tool) => (
                    <a
                      key={tool.label}
                      href={tool.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-blue-500/60 bg-slate-50/70 dark:bg-slate-950/40 flex items-center justify-between gap-2 transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {tool.label}
                        </div>
                        <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate">
                          {tool.category}
                        </div>
                      </div>
                      <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                    </a>
                  ))}
                </div>
              </div>
            </div>
          )}
        </section>
      )}

      {/* MAC ADDRESS HARDWARE VENDOR & LEGAL WI-FI BSSID LOCATION */}
      {showNetworkBlock && result.macIntel && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <MapPin className="w-4 h-4 text-amber-600 dark:text-amber-400" />
                <span>MAC Address Hardware Vendor &amp; Legal BSSID Location</span>
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                IEEE OUI manufacturer database and open crowdsourced Wi-Fi access point geolocation
              </p>
            </div>
            {renderSaveButton(
              result.macIntel.macNormalized,
              'mac',
              result.macIntel.vendor ? `MAC Vendor: ${result.macIntel.vendor}` : 'MAC / BSSID Identifier'
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-1">
              <div className="text-slate-500 dark:text-slate-400">Normalized MAC / OUI</div>
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                {result.macIntel.macNormalized}
              </div>
              <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                OUI Prefix: {result.macIntel.ouiPrefix}
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-1">
              <div className="text-slate-500 dark:text-slate-400">Hardware Manufacturer</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100 break-words">
                {result.macIntel.vendor || (result.macIntel.isLocallyAdministered ? 'Randomized (No Permanent Vendor)' : 'Unlisted in OUI Registry')}
              </div>
              {(result.macIntel.vendorCountry || result.macIntel.blockType) && (
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  {[result.macIntel.vendorCountry, result.macIntel.blockType].filter(Boolean).join(' · ')}
                </div>
              )}
            </div>

            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-1">
              <div className="text-slate-500 dark:text-slate-400">Address Classification</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                {result.macIntel.assignmentType}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {result.macIntel.isMulticast ? 'Multicast Group Bit' : 'Unicast Device Address'}
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-1">
              <div className="text-slate-500 dark:text-slate-400">Public BSSID Geolocation</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                {result.macIntel.geolocationFound
                  ? `${result.macIntel.bssidLocations.length} Public Coordinate Match${result.macIntel.bssidLocations.length === 1 ? '' : 'es'}`
                  : 'No Public Coordinates Indexed'}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {result.macIntel.bssidLocations[0]?.city || result.macIntel.bssidLocations[0]?.country || 'Passive Wi-Fi AP registries checked'}
              </div>
            </div>
          </div>

          {result.macIntel.vendorAddress && (
            <div className="p-3 rounded-lg bg-slate-50/70 dark:bg-slate-950/40 border border-slate-200 dark:border-slate-800 text-xs text-slate-700 dark:text-slate-300">
              <span className="font-semibold text-slate-900 dark:text-slate-100">Manufacturer HQ Address:</span>{' '}
              {result.macIntel.vendorAddress}
              {result.macIntel.blockRange ? ` · IEEE Block ${result.macIntel.blockRange}` : ''}
            </div>
          )}

          {/* MAC-to-IP Hunt, IPv6 EUI-64 & Session Log Correlation */}
          <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Linked IP Address Hunt &amp; IPv6 EUI-64 Derivation
              </div>
              {result.macIntel.ipv6Eui64Suffix && (
                <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                  IPv6 EUI-64 Interface ID: <span className="font-semibold text-slate-900 dark:text-slate-100">::{result.macIntel.ipv6Eui64Suffix}</span>
                </div>
              )}
            </div>

            <p className="text-slate-600 dark:text-slate-300">
              {result.macIntel.ipHuntNote}
            </p>

            {result.macIntel.linkedPublicIps.length > 0 && (
              <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                {result.macIntel.linkedPublicIps.map((ipMatch) => (
                  <div key={ipMatch.ip} className="p-3 flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {ipMatch.ip}
                        </span>
                        <span className="text-[11px] font-medium text-blue-600 dark:text-blue-400">
                          {ipMatch.source}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-600 dark:text-slate-300">
                        {[ipMatch.city, ipMatch.region, ipMatch.country, ipMatch.org].filter(Boolean).join(' · ') || 'Public IP matched in telemetry'}
                      </div>
                      {ipMatch.evidenceUrl && (
                        <a
                          href={ipMatch.evidenceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-blue-600 dark:text-slate-400 dark:hover:text-blue-400 hover:underline"
                        >
                          <span>Source Evidence</span>
                          <ArrowUpRight className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => onPivot(ipMatch.ip, 'ip')}
                        className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700"
                      >
                        Trace IP &amp; Location
                      </button>
                      {renderSaveButton(ipMatch.ip, 'ip', `Linked to MAC ${result.macIntel!.macNormalized}`)}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {(() => {
              const targetNorm = result.macIntel.macNormalized.toLowerCase();
              const sessionFileIps = Array.from(
                new Set(
                  uploadedFiles
                    .filter((f) =>
                      f.targets.some(
                        (t) => t.type === 'mac' && t.value.toLowerCase() === targetNorm
                      ) ||
                      f.summary.toLowerCase().includes(targetNorm)
                    )
                    .flatMap((f) => f.targets.filter((t) => t.type === 'ip').map((t) => t.value))
                )
              );
              if (sessionFileIps.length === 0) return null;
              return (
                <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-1.5">
                  <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-200">
                    Correlated IPs From Your Uploaded Logs ({sessionFileIps.length})
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {sessionFileIps.map((ip) => (
                      <button
                        key={ip}
                        type="button"
                        onClick={() => onPivot(ip, 'ip')}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-blue-500/30 bg-white dark:bg-slate-900 font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-950/30"
                      >
                        <span>Trace {ip}</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    ))}
                  </div>
                </div>
              );
            })()}
          </div>

          {macVisualMap.markers.length > 0 && (
            <div className="space-y-3">
              <OpenSourceMap
                isDark={isDark}
                zoom={macVisualMap.hasDirectPin ? 13 : 10}
                caption={macVisualMap.caption}
                markers={macVisualMap.markers}
              />
              {!macVisualMap.hasDirectPin && (
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Visual map context: No public BSSID radio coordinates were indexed for {result.macIntel.macNormalized}, so the map plots your auto-checked active network public IP (NAT gateway) and/or the IEEE OUI hardware manufacturer origin rather than guessing private LAN coordinates.
                </p>
              )}
            </div>
          )}

          {!result.geoIp && (
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  Automatic Public Network IP Check (NAT / Gateway Context)
                </div>
                {myIpTelemetry && (
                  <button
                    type="button"
                    onClick={() => onPivot(myIpTelemetry.ip, 'ip')}
                    className="px-2.5 py-1 text-[11px] font-semibold rounded-md bg-blue-600 text-white hover:bg-blue-700"
                  >
                    Inspect {myIpTelemetry.ip}
                  </button>
                )}
              </div>
              {loadingMyIp && !myIpTelemetry ? (
                <div className="text-slate-500 dark:text-slate-400">
                  Checking active public network IP, GeoIP location, and Shodan ports…
                </div>
              ) : myIpTelemetry ? (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
                  <div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Active Public IP</div>
                    <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {myIpTelemetry.ip}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Network Location &amp; ISP</div>
                    <div className="text-slate-800 dark:text-slate-200">
                      {[myIpTelemetry.geoIp?.city, myIpTelemetry.geoIp?.region, myIpTelemetry.geoIp?.country]
                        .filter(Boolean)
                        .join(', ') || 'Unknown'}
                      {myIpTelemetry.geoIp?.org ? ` · ${myIpTelemetry.geoIp.org}` : ''}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Shodan Open Ports</div>
                    <div className="font-mono text-slate-800 dark:text-slate-200">
                      {myIpTelemetry.ipOsint?.openPorts.length
                        ? myIpTelemetry.ipOsint.openPorts.join(', ')
                        : 'None indexed'}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="text-slate-500 dark:text-slate-400">
                  Run What&apos;s My IP to attach your active network gateway IP context.
                </div>
              )}
            </div>
          )}

          <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs text-slate-600 dark:text-slate-300">
            {result.macIntel.geolocationNote}
          </div>

          {result.macIntel.bssidLocations.length > 0 && (
            <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 text-xs">
              {result.macIntel.bssidLocations.map((loc, idx) => (
                <div key={idx} className="p-3 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      {loc.source}
                      {loc.ssid ? ` · SSID: ${loc.ssid}` : ''}
                    </div>
                    <div className="font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                      {loc.latitude.toFixed(6)}, {loc.longitude.toFixed(6)}
                      {loc.rangeMeters ? ` (±${loc.rangeMeters} m range)` : ''}
                    </div>
                    {loc.address && (
                      <div className="text-slate-500 dark:text-slate-400">
                        {loc.address}
                      </div>
                    )}
                    {loc.lastSeen && (
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        Observed: {loc.lastSeen.slice(0, 19).replace('T', ' ')}
                      </div>
                    )}
                  </div>
                  <a
                    href={`https://www.openstreetmap.org/?mlat=${encodeURIComponent(String(loc.latitude))}&mlon=${encodeURIComponent(String(loc.longitude))}#map=16/${encodeURIComponent(String(loc.latitude))}/${encodeURIComponent(String(loc.longitude))}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                  >
                    <span>OpenStreetMap</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </a>
                </div>
              ))}
            </div>
          )}

          <div className="space-y-2 pt-1">
            <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Verified Legal MAC &amp; Wireless BSSID Databases
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2 text-xs">
              {result.macIntel.legalLookupLinks.map((lk) => (
                <a
                  key={lk.label}
                  href={lk.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-blue-500/60 bg-slate-50/70 dark:bg-slate-950/40 flex items-center justify-between gap-2 transition-colors"
                >
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {lk.label}
                    </div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate">
                      {lk.category}
                    </div>
                  </div>
                  <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                </a>
              ))}
            </div>
          </div>
        </section>
      )}

      {/* LIVE PUBLIC ACTIVITY & PRESENCE WATCH */}
      {(showAccountsBlock || showNetworkBlock) && (
        <ActivityWatchCard
          authSession={authSession}
          result={result}
          onPinObservable={onPinObservable}
          pinnedValues={pinnedValues}
        />
      )}

      {/* PUBLIC PROFILE LOCATIONS & VISUAL MAP (ACTIVE SOCIAL LOCATION HUNT) */}
      {(showNetworkBlock || showAccountsBlock) &&
        (result.detectedType === 'username' ||
          (result.profileLocations && result.profileLocations.length > 0)) && (
        <section id="location-hq" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Active Social Account Locations &amp; Geo-Hunt
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Extracts and geocodes public location signals when location sharing is enabled on active social profiles (profile location, bio pin, business address, or public post check-ins)
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {result.activeHints?.preferredSite && (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-blue-500/10 text-blue-700 dark:text-blue-300 font-mono text-xs border border-blue-500/30">
                  <span>Filtered: {result.activeHints.preferredSite}</span>
                </span>
              )}
              {(() => {
                const allChecks = result.usernameChecks ?? [];
                const verified = allChecks.filter(
                  (a) => a.status === 'found' && a.matchConfidence !== 'uncorrelated'
                );
                const pref = result.activeHints?.preferredSite?.trim();
                const prefLower = pref?.toLowerCase() ?? '';
                const matchingPreferred = pref
                  ? verified.find(
                      (a) =>
                        a.platform.toLowerCase().includes(prefLower) ||
                        a.url.toLowerCase().includes(prefLower)
                    ) ||
                    allChecks.find(
                      (a) =>
                        a.platform.toLowerCase().includes(prefLower) ||
                        a.url.toLowerCase().includes(prefLower)
                    )
                  : null;

                if (pref) {
                  const cleanHandle = (result.target || '')
                    .replace(/^@+/, '')
                    .replace(/\s+/g, '')
                    .replace(/[^a-zA-Z0-9._-]/g, '');
                  const encHandle = encodeURIComponent(cleanHandle);
                  let fallbackUrl = matchingPreferred && /^https?:\/\//i.test(matchingPreferred.url) ? matchingPreferred.url : '';
                  let fallbackLabel = matchingPreferred?.platform || pref;

                  if (!fallbackUrl) {
                    if (/tiktok/i.test(prefLower)) {
                      fallbackLabel = 'TikTok';
                      fallbackUrl = cleanHandle ? `https://www.tiktok.com/@${encHandle}` : 'https://www.tiktok.com/';
                    } else if (/instagram/i.test(prefLower)) {
                      fallbackLabel = 'Instagram';
                      fallbackUrl = cleanHandle ? `https://www.instagram.com/${encHandle}/` : 'https://www.instagram.com/';
                    } else if (/threads/i.test(prefLower)) {
                      fallbackLabel = 'Threads';
                      fallbackUrl = cleanHandle ? `https://www.threads.net/@${encHandle}` : 'https://www.threads.net/';
                    } else if (/whatsapp|wa\.me/i.test(prefLower)) {
                      fallbackLabel = 'WhatsApp';
                      const digits = (result.target || '').replace(/[^0-9]/g, '');
                      fallbackUrl = digits.length >= 7 ? `https://wa.me/${digits}` : 'https://web.whatsapp.com/';
                    } else if (/facebook/i.test(prefLower)) {
                      fallbackLabel = 'Facebook';
                      fallbackUrl = cleanHandle ? `https://www.facebook.com/${encHandle}` : 'https://www.facebook.com/';
                    } else if (/^(x|twitter)/i.test(prefLower) || /x\.com/i.test(prefLower)) {
                      fallbackLabel = 'X';
                      fallbackUrl = cleanHandle ? `https://x.com/${encHandle}` : 'https://x.com/';
                    } else if (/reddit/i.test(prefLower)) {
                      fallbackLabel = 'Reddit';
                      fallbackUrl = cleanHandle ? `https://www.reddit.com/user/${encHandle}` : 'https://www.reddit.com/';
                    } else if (/youtube/i.test(prefLower)) {
                      fallbackLabel = 'YouTube';
                      fallbackUrl = cleanHandle ? `https://www.youtube.com/@${encHandle}` : 'https://www.youtube.com/';
                    } else if (pref.includes('.')) {
                      fallbackUrl = `https://${pref}`;
                    } else {
                      fallbackUrl = `https://www.google.com/search?q=${encodeURIComponent(`${result.target} site:${pref}`)}`;
                    }
                  }

                  return (
                    <a
                      href={fallbackUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-xs font-semibold text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20"
                    >
                      <span>Open {fallbackLabel} Profile</span>
                      <ArrowUpRight className="w-3.5 h-3.5" />
                    </a>
                  );
                }

                if (verified.length > 0) {
                  return (
                    <a
                      href="#verified-footprint"
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <span>Verified Profiles ({verified.length})</span>
                      <ChevronDown className="w-3.5 h-3.5" />
                    </a>
                  );
                }

                return null;
              })()}
            </div>
          </div>

          {(profileLocationMarkers.length > 0 || (result.profileLocations && result.profileLocations.length > 0)) ? (
            <>
              {result.geoIp && (
                <div className="p-3 rounded-lg border border-indigo-200 dark:border-indigo-900/50 bg-indigo-50/50 dark:bg-indigo-950/20 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-bold text-indigo-700 dark:text-indigo-300">
                      Auto-Resolved IP: {result.geoIp.ip}
                    </span>
                    {result.geoIp.resolvedHost && (
                      <span className="font-mono text-slate-600 dark:text-slate-300">
                        ({result.geoIp.resolvedHost})
                      </span>
                    )}
                    <span className="text-slate-600 dark:text-slate-300">
                      · {[result.geoIp.city, result.geoIp.region, result.geoIp.country].filter(Boolean).join(', ') || 'Public Network'}
                    </span>
                  </div>
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    {result.geoIp.attribution || 'FindMe 24/7 Inbuilt IP Geolocator'}
                  </span>
                </div>
              )}

              {profileLocationMarkers.length > 0 && (
                <OpenSourceMap
                  markers={profileLocationMarkers}
                  zoom={10}
                  heightClass="h-72"
                  isDark={isDark}
                  caption={`Public Locations & Auto-Resolved IP for ${result.target}`}
                />
              )}

              {result.profileLocations && result.profileLocations.length > 0 && (

              <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30">
                {result.profileLocations.map((loc, idx) => (
                  <div
                    key={`${loc.source}-${loc.locationText}-${idx}`}
                    className="p-3.5 flex flex-wrap items-start justify-between gap-3 text-xs"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <MapPin className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                        <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {loc.locationText}
                        </span>
                        <span aria-hidden="true" className="text-slate-400">·</span>
                        <span className="text-xs text-slate-600 dark:text-slate-300">
                          {loc.source}
                        </span>
                        <span aria-hidden="true" className="text-slate-400">·</span>
                        <span
                          className={`text-xs font-medium ${
                            loc.confidence === 'high'
                              ? 'text-emerald-700 dark:text-emerald-300'
                              : loc.confidence === 'medium'
                                ? 'text-amber-700 dark:text-amber-300'
                                : 'text-slate-600 dark:text-slate-400'
                          }`}
                        >
                          {loc.confidence === 'high' ? 'High confidence' : loc.confidence === 'medium' ? 'Medium confidence' : 'Low confidence'}
                        </span>
                      </div>

                      {loc.snippet && (
                        <div className="text-slate-600 dark:text-slate-300">
                          {loc.snippet}
                        </div>
                      )}

                      {typeof loc.latitude === 'number' && typeof loc.longitude === 'number' && (
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                          {loc.latitude.toFixed(5)}, {loc.longitude.toFixed(5)}
                          {loc.resolvedAddress ? ` · ${loc.resolvedAddress}` : ''}
                        </div>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      {typeof loc.latitude === 'number' && typeof loc.longitude === 'number' && (
                        <a
                          href={`https://www.openstreetmap.org/?mlat=${encodeURIComponent(String(loc.latitude))}&mlon=${encodeURIComponent(String(loc.longitude))}#map=16/${encodeURIComponent(String(loc.latitude))}/${encodeURIComponent(String(loc.longitude))}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-medium text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <span>OpenStreetMap</span>
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </a>
                      )}
                      {loc.evidenceUrl && /^https?:\/\//i.test(loc.evidenceUrl) && (
                        <a
                          href={loc.evidenceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <span>Source</span>
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </a>
                      )}
                      {renderSaveButton(loc.locationText, 'entity', `Public Location (${loc.source})`)}
                    </div>
                  </div>
                ))}
              </div>
              )}
            </>
          ) : (
            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs text-slate-600 dark:text-slate-300 space-y-1">
              <div className="font-medium text-slate-800 dark:text-slate-200">
                Location sharing is off or private across active profiles for @{result.target}
              </div>
              <p className="text-slate-500 dark:text-slate-400">
                FindMe locates an active account whenever public location sharing is turned on (profile city/hometown, bio pin, business address, or tagged post check-ins). Accounts with location set to private do not broadcast device GPS publicly.
              </p>
            </div>
          )}
        </section>
      )}

      {/* TARGET CAMERA & SATELLITE OVERWATCH (AUTO-ARMED ON COORDINATE RESOLUTION) */}
      {showNetworkBlock && (() => {
        const activeOverwatch = liveOverwatch ?? result.geoOverwatch ?? null;
        if (!activeOverwatch) return null;

        const overwatchMarkers: OpenSourceMapMarker[] = [
          {
            id: 'dossier-ow-target',
            title: activeOverwatch.anchorLabel,
            subtitle: `${activeOverwatch.anchorLat.toFixed(4)}, ${activeOverwatch.anchorLng.toFixed(4)} (${activeOverwatch.anchorSource})`,
            kind: 'ip',
            lat: activeOverwatch.anchorLat,
            lng: activeOverwatch.anchorLng,
          },
          ...activeOverwatch.cameras
            .filter((c) => c.cameraType !== 'public_stream')
            .slice(0, 12)
            .map((cam) => ({
              id: `dossier-ow-cam-${cam.id}`,
              title: cam.title,
              subtitle: `${cam.distanceKm.toFixed(2)} km · ${cam.operator || cam.source}`,
              kind: 'camera' as const,
              lat: cam.lat,
              lng: cam.lng,
            })),
          ...activeOverwatch.satellites.slice(0, 6).map((sat) => ({
            id: `dossier-ow-sat-${sat.noradId}`,
            title: `${sat.name} (${sat.elevationDeg.toFixed(1)} deg elev)`,
            subtitle: `${sat.groundRangeKm.toFixed(0)} km ground range · ${sat.altitudeKm.toFixed(0)} km alt`,
            kind: 'satellite' as const,
            lat: sat.lat,
            lng: sat.lng,
          })),
        ];

        const physicalCameras = activeOverwatch.cameras.filter((c) => c.cameraType !== 'public_stream');
        const portalCameras = activeOverwatch.cameras.filter((c) => c.cameraType === 'public_stream');
        const overheadSatellites = activeOverwatch.satellites.filter(
          (s) => s.overheadStatus === 'directly_overhead' || s.overheadStatus === 'in_horizon'
        );

        return (
          <section
            id="geo-overwatch"
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4"
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                  <Satellite className="w-4 h-4 text-violet-600 dark:text-violet-400" />
                  <span>Target Camera &amp; Satellite Overwatch</span>
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Automatic public sensor &amp; live orbital SGP4 pass check around locked coordinates ({activeOverwatch.anchorLabel}, {activeOverwatch.radiusKm} km perimeter)
                </p>
              </div>
              {onOpenOverwatch && (
                <button
                  type="button"
                  onClick={onOpenOverwatch}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-blue-600 text-white text-xs font-semibold hover:bg-slate-800 dark:hover:bg-blue-700 transition-colors shrink-0"
                >
                  <Video className="w-3.5 h-3.5" />
                  <span>Open Live Overwatch Monitor</span>
                </button>
              )}
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                <div className="text-slate-500 dark:text-slate-400">Locked Coordinates</div>
                <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                  {activeOverwatch.anchorLat.toFixed(4)}, {activeOverwatch.anchorLng.toFixed(4)}
                </div>
              </div>
              <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                <div className="text-slate-500 dark:text-slate-400">Nearby Public Cameras</div>
                <div className="mt-1 text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                  {physicalCameras.length}
                </div>
              </div>
              <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                <div className="text-slate-500 dark:text-slate-400">Satellites In Horizon</div>
                <div className="mt-1 text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                  {overheadSatellites.length}
                </div>
              </div>
              <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
                <div className="text-slate-500 dark:text-slate-400">City Traffic Portals</div>
                <div className="mt-1 text-base font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                  {portalCameras.length}
                </div>
              </div>
            </div>

            {overwatchMarkers.length > 0 && (
              <OpenSourceMap
                markers={overwatchMarkers}
                zoom={12}
                heightClass="h-64"
                isDark={isDark}
                caption={`Overwatch Perimeter (${activeOverwatch.radiusKm} km) · ${physicalCameras.length} Public Cameras · ${overheadSatellites.length} Overhead Satellites`}
              />
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 p-3.5 space-y-2.5">
                <div className="flex items-center justify-between text-xs font-semibold text-slate-800 dark:text-slate-200">
                  <span className="flex items-center gap-1.5">
                    <Camera className="w-3.5 h-3.5 text-red-500" />
                    <span>Closest Public Cameras &amp; Portals</span>
                  </span>
                  <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                    {activeOverwatch.cameras.length} found
                  </span>
                </div>
                {activeOverwatch.cameras.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    No indexed OSM cameras inside {activeOverwatch.radiusKm} km. Open Live Overwatch Monitor to widen radius up to 25 km or inspect Street View.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800">
                    {activeOverwatch.cameras.slice(0, 4).map((cam) => (
                      <div key={cam.id} className="py-2 flex items-center justify-between gap-2 text-xs">
                        <div className="min-w-0">
                          <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                            {cam.title}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums truncate">
                            {cam.cameraType === 'public_stream' ? 'Municipal Portal' : `${cam.distanceKm.toFixed(2)} km`}
                            {cam.operator ? ` · ${cam.operator}` : ''}
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                          {cam.streetViewUrl && (
                            <a
                              href={cam.streetViewUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="px-2 py-1 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              Street View
                            </a>
                          )}
                          {(cam.streamOrSourceUrl || cam.mapUrl) && (
                            <a
                              href={cam.streamOrSourceUrl || cam.mapUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="px-2 py-1 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              {cam.streamOrSourceUrl ? 'Feed' : 'Map'}
                            </a>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 p-3.5 space-y-2.5">
                <div className="flex items-center justify-between text-xs font-semibold text-slate-800 dark:text-slate-200">
                  <span className="flex items-center gap-1.5">
                    <Satellite className="w-3.5 h-3.5 text-violet-500" />
                    <span>Overhead &amp; Approaching Satellites (SGP4)</span>
                  </span>
                  <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                    {activeOverwatch.satellites.length} tracked
                  </span>
                </div>
                {activeOverwatch.satellites.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    No orbital telemetry returned in this pass. Use Live Overwatch Monitor to retry live CelesTrak ephemeris.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800">
                    {activeOverwatch.satellites.slice(0, 4).map((sat) => (
                      <div key={sat.noradId} className="py-2 flex items-center justify-between gap-2 text-xs">
                        <div className="min-w-0">
                          <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                            {sat.name}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums truncate">
                            NORAD {sat.noradId} · Alt {sat.altitudeKm.toFixed(0)} km · Range {sat.groundRangeKm.toFixed(0)} km
                          </div>
                        </div>
                        <div className="text-right shrink-0 font-mono tabular-nums">
                          <div
                            className={`text-[11px] font-semibold ${
                              sat.overheadStatus === 'directly_overhead'
                                ? 'text-violet-600 dark:text-violet-400'
                                : sat.overheadStatus === 'in_horizon'
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-slate-500 dark:text-slate-400'
                            }`}
                          >
                            {sat.elevationDeg.toFixed(1)} deg elev
                          </div>
                          <div className="text-[10px] text-slate-500 dark:text-slate-400">
                            {sat.overheadStatus === 'directly_overhead'
                              ? 'Directly Overhead'
                              : sat.overheadStatus === 'in_horizon'
                                ? 'In Horizon'
                                : 'Approaching'}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </section>
        );
      })()}

      {/* MATCHING WEBSITES FOR THIS NAME */}
      {(showAccountsBlock || showNetworkBlock) && result.discoveredSites && result.discoveredSites.length > 0 && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Websites Using This Name ({result.discoveredSites.length})
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Live internet domains matching &ldquo;{result.target}&rdquo; — click Inspect to investigate who owns them
              </p>
            </div>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {result.discoveredSites.map((site) => (
              <div
                key={site.domain}
                className="p-4 flex flex-wrap items-center justify-between gap-4"
              >
                <div className="min-w-0">
                  <div className="text-sm font-semibold font-mono text-slate-900 dark:text-slate-100">
                    {site.domain}
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                    IP: {site.ip} {site.hasMail ? '· Mail active' : ''}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <a
                    href={`https://${site.domain}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <span>Visit</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </a>
                  <button
                    onClick={() => onPivot(site.domain, 'domain')}
                    className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700"
                  >
                    Inspect Website
                  </button>
                  {renderSaveButton(site.domain, 'domain', 'Matching Website')}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* VERIFIED IN-APP SOCIAL, CREATOR & DEVELOPER PROFILES */}
      {showAccountsBlock && result.usernameChecks && result.usernameChecks.length > 0 && (
        <section id="verified-footprint" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Verified Social, Creator &amp; Developer Profiles ({foundAccounts.length})
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
                  Resolved directly inside FindMe across {result.usernameChecks.length} platform APIs, cryptographic proofs &amp; verified web search
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-950/70">
                  {(['all', 'Social', 'Developer', 'Gaming'] as const).map((cat) => (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setAccountFilter(cat)}
                      className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                        accountFilter === cat
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      }`}
                    >
                      {cat === 'all' ? 'All' : cat}
                    </button>
                  ))}
                </div>

                {uncorrelatedAccounts.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setShowUncorrelatedAccounts((v) => !v)}
                    className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap ${
                      showUncorrelatedAccounts
                        ? 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                        : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                    }`}
                  >
                    {showUncorrelatedAccounts
                      ? `Hide Isolated (${uncorrelatedAccounts.length})`
                      : `Isolated Uncorrelated (${uncorrelatedAccounts.length})`}
                  </button>
                )}

                {unmatchedAccounts.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setShowUnmatchedAccounts((v) => !v)}
                    className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap ${
                      showUnmatchedAccounts
                        ? 'border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300'
                        : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                    }`}
                  >
                    {showUnmatchedAccounts
                      ? `Verified Only (${foundAccounts.length})`
                      : `Show Unmatched (${unmatchedAccounts.length})`}
                  </button>
                )}
              </div>
            </div>

            {result.entityDisambiguation &&
              (result.entityDisambiguation.activeConstraints.length > 0 ||
                result.entityDisambiguation.uncorrelatedCount > 0) && (
                <div className="rounded-lg border border-blue-500/25 bg-blue-500/5 px-3.5 py-2.5 flex flex-wrap items-start justify-between gap-2 text-xs">
                  <div className="flex items-start gap-2 min-w-0">
                    <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
                    <div className="space-y-1">
                      <div className="font-semibold text-slate-800 dark:text-slate-100">
                        Entity Disambiguation Lock Active · Target: {result.entityDisambiguation.targetPersona}
                      </div>
                      <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                        {result.entityDisambiguation.summary}
                      </p>
                    </div>
                  </div>
                </div>
              )}

            <div className="relative max-w-md">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={profileSearchQuery}
                onChange={(e) => setProfileSearchQuery(e.target.value)}
                placeholder="Filter resolved profiles by platform, handle, or bio..."
                className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
              />
            </div>
          </div>

          {filteredAccounts.length === 0 ? (
            <div className="p-6 text-xs text-slate-500 dark:text-slate-400 flex flex-wrap items-center justify-between gap-3">
              <span>
                {uncorrelatedAccounts.length > 0 && !showUncorrelatedAccounts
                  ? `No target-corroborated profiles matched your active filter (${uncorrelatedAccounts.length} unrelated third-party account(s) sharing this handle were isolated).`
                  : 'No verified profiles matched this filter.'}
              </span>
              <div className="flex flex-wrap items-center gap-2">
                {uncorrelatedAccounts.length > 0 && !showUncorrelatedAccounts && (
                  <button
                    type="button"
                    onClick={() => setShowUncorrelatedAccounts(true)}
                    className="px-3 py-1.5 rounded-lg border border-amber-500/40 text-amber-700 dark:text-amber-300 font-medium hover:bg-amber-500/10"
                  >
                    Inspect Isolated ({uncorrelatedAccounts.length})
                  </button>
                )}
                {(profileSearchQuery || accountFilter !== 'all') && (
                  <button
                    type="button"
                    onClick={() => {
                      setProfileSearchQuery('');
                      setAccountFilter('all');
                    }}
                    className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 font-medium hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    Reset Filters
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="p-5 grid grid-cols-1 lg:grid-cols-2 gap-4">
              {filteredAccounts.map((item, idx) => {
                const isFound = item.status === 'found';
                const safeUrl = /^https?:\/\//i.test(item.url) ? item.url : '';
                const avatarKey = `${item.platform}-${item.url}-${idx}`;
                const hasAvatar = Boolean(item.avatarUrl && /^https?:\/\//i.test(item.avatarUrl) && !failedAvatars[avatarKey]);
                const metaEntries = Object.entries(item.metadata ?? {}).filter(
                  ([k, v]) => k !== 'Bio' && k !== 'Handle' && k !== 'Name' && String(v).trim().length > 0
                );
                const websiteMeta = typeof item.metadata?.Website === 'string' ? item.metadata.Website : '';
                let pivotWebsiteHost = '';
                if (websiteMeta) {
                  try {
                    pivotWebsiteHost = new URL(
                      /^https?:\/\//i.test(websiteMeta) ? websiteMeta : `https://${websiteMeta}`
                    ).hostname.replace(/^www\./i, '');
                  } catch {
                    pivotWebsiteHost = '';
                  }
                }

                return (
                  <div
                    key={`${item.platform}-${item.handle || item.url}-${idx}`}
                    className={`rounded-xl border p-4 flex flex-col justify-between gap-3 transition-colors ${
                      isFound
                        ? 'border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40'
                        : 'border-slate-200/70 dark:border-slate-800/60 bg-slate-50/20 dark:bg-slate-950/20 opacity-80'
                    }`}
                  >
                    <div className="space-y-2.5">
                      {/* Header: Avatar + Identity + Inline Actions */}
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-start gap-3 min-w-0">
                          {hasAvatar ? (
                            <img
                              src={item.avatarUrl}
                              alt={`${item.displayName || item.platform} avatar`}
                              referrerPolicy="no-referrer"
                              onError={() => setFailedAvatars((prev) => ({...prev, [avatarKey]: true}))}
                              className="w-11 h-11 rounded-lg object-cover border border-slate-200 dark:border-slate-700 shrink-0 bg-slate-100 dark:bg-slate-800"
                            />
                          ) : (
                            <div className="w-11 h-11 rounded-lg bg-slate-200/70 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 flex items-center justify-center text-xs font-mono font-bold text-slate-700 dark:text-slate-300 shrink-0">
                              {item.platform.slice(0, 2).toUpperCase()}
                            </div>
                          )}

                          <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                                  {item.displayName || item.platform}
                                </span>
                                {item.handle && (
                                  <span className="text-xs font-mono text-blue-600 dark:text-blue-400 truncate">
                                    {item.handle}
                                  </span>
                                )}
                                {isFound && item.matchConfidence === 'corroborated' && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-medium rounded bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30">
                                    Target Match
                                  </span>
                                )}
                                {isFound && item.matchConfidence === 'uncorrelated' && (
                                  <span className="px-1.5 py-0.5 text-[10px] font-medium rounded bg-amber-500/10 text-amber-700 dark:text-amber-300 border border-amber-500/30">
                                    Uncorrelated Homonym
                                  </span>
                                )}
                              </div>
                              <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                                <span className="font-medium text-slate-700 dark:text-slate-300">{item.platform}</span>
                                <span aria-hidden="true">·</span>
                                <span>{item.category}</span>
                                {item.provider && (
                                  <>
                                    <span aria-hidden="true">·</span>
                                    <span>{item.provider}</span>
                                  </>
                                )}
                                <span aria-hidden="true">·</span>
                                <span
                                  className={
                                    isFound
                                      ? item.matchConfidence === 'uncorrelated'
                                        ? 'text-amber-600 dark:text-amber-400 font-medium'
                                        : 'text-emerald-600 dark:text-emerald-400 font-medium'
                                      : 'text-slate-400 dark:text-slate-500'
                                  }
                                >
                                  {isFound
                                    ? item.matchConfidence === 'uncorrelated'
                                      ? 'Isolated (Unverified Match)'
                                      : 'Verified In-App'
                                    : item.status === 'rate_limited'
                                      ? 'Login Wall'
                                      : 'Not Registered'}
                                </span>
                              </div>
                              {isFound && item.disambiguationNote && (
                                <div className="mt-1 text-[11px] text-amber-700 dark:text-amber-300">
                                  {item.disambiguationNote}
                                </div>
                              )}
                          </div>
                        </div>

                        {safeUrl && (
                          <div className="flex items-center gap-1.5 shrink-0">
                            {isFound && renderSaveButton(safeUrl, 'entity', `${item.platform} Profile`)}
                            <a
                              href={safeUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              title={`Open ${item.platform} profile directly`}
                              className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded-md border whitespace-nowrap transition-colors ${
                                isFound
                                  ? 'border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300 hover:bg-blue-500/20'
                                  : item.status === 'rate_limited'
                                    ? 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300 hover:bg-amber-500/20'
                                    : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                              }`}
                            >
                              <span>Open {item.platform}</span>
                              <ArrowUpRight className="w-3 h-3" />
                            </a>
                          </div>
                        )}
                      </div>

                      {/* Full In-App Bio / Summary */}
                      {(item.bio || item.summary) && (
                        <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed whitespace-pre-line break-words">
                          {item.bio || item.summary}
                        </p>
                      )}

                      {/* Key Metrics & Profile Attributes */}
                      {isFound && metaEntries.length > 0 && (
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 pt-1 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-400">
                          {metaEntries.map(([k, v]) => (
                            <div key={k} className="inline-flex items-center gap-1">
                              <span className="text-slate-400 dark:text-slate-500">{k}:</span>
                              <span className="font-semibold text-slate-800 dark:text-slate-200 break-all">
                                {String(v)}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}

                      {/* Active Account Public Location Status */}
                      {isFound && (() => {
                        const acctLocation =
                          item.locationLabel ||
                          (typeof item.metadata?.Location === 'string' ? item.metadata.Location : '');
                        const hasCoords =
                          typeof item.latitude === 'number' && typeof item.longitude === 'number';
                        return acctLocation ? (
                          <div className="pt-2 border-t border-slate-200/80 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-xs">
                            <div className="min-w-0 flex flex-wrap items-center gap-1.5 text-emerald-700 dark:text-emerald-300">
                              <MapPin className="w-3.5 h-3.5 shrink-0" />
                              <span className="font-semibold">{acctLocation}</span>
                              <span aria-hidden="true" className="text-slate-400">·</span>
                              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                                {item.locationSource || 'Public Location On'}
                              </span>
                              {hasCoords && (
                                <>
                                  <span aria-hidden="true" className="text-slate-400">·</span>
                                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                                    {item.latitude!.toFixed(4)}, {item.longitude!.toFixed(4)}
                                  </span>
                                </>
                              )}
                            </div>
                            {hasCoords && (
                              <div className="flex items-center gap-2 shrink-0 text-[11px]">
                                <a
                                  href="#location-hq"
                                  className="font-medium text-blue-600 dark:text-blue-400 hover:underline"
                                >
                                  View on Map
                                </a>
                                <span aria-hidden="true" className="text-slate-400">·</span>
                                <a
                                  href={`https://www.openstreetmap.org/?mlat=${encodeURIComponent(String(item.latitude))}&mlon=${encodeURIComponent(String(item.longitude))}#map=16/${encodeURIComponent(String(item.latitude))}/${encodeURIComponent(String(item.longitude))}`}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-flex items-center gap-0.5 font-medium text-slate-600 dark:text-slate-300 hover:underline"
                                >
                                  <span>OSM Map</span>
                                  <ArrowUpRight className="w-3 h-3" />
                                </a>
                              </div>
                            )}
                          </div>
                        ) : (
                          <div className="pt-2 border-t border-slate-200/80 dark:border-slate-800/80 flex items-center gap-1.5 text-[11px] text-slate-400 dark:text-slate-500">
                            <MapPin className="w-3 h-3 shrink-0" />
                            <span>Location sharing private / not publicly disclosed on this account</span>
                          </div>
                        );
                      })()}

                      {/* Recent Public Highlights / Repos / Posts */}
                      {isFound && item.highlights && item.highlights.length > 0 && (
                        <div className="pt-2 border-t border-slate-200/80 dark:border-slate-800/80 space-y-1">
                          <div className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                            Recent Public Activity
                          </div>
                          <ul className="space-y-1 text-xs text-slate-700 dark:text-slate-300">
                            {item.highlights.map((hl, hIdx) => (
                              <li key={hIdx} className="flex items-start gap-1.5">
                                <span className="text-blue-500 mt-0.5 shrink-0">•</span>
                                <span className="break-words">{hl}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>

                    {/* In-App Pivot Actions (Linked Websites / Cross-Verified Links) */}
                    {isFound && (pivotWebsiteHost || (item.verifiedLinks && item.verifiedLinks.length > 0)) && (
                      <div className="pt-2 border-t border-slate-200/80 dark:border-slate-800/80 flex flex-wrap items-center gap-2 text-[11px]">
                        {pivotWebsiteHost && (
                          <button
                            type="button"
                            onClick={() => onPivot(pivotWebsiteHost, 'domain')}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-blue-500/10 text-blue-700 dark:text-blue-300 hover:bg-blue-500/20 font-medium transition-colors"
                          >
                            <Globe className="w-3 h-3" />
                            <span>Pivot Domain: {pivotWebsiteHost}</span>
                          </button>
                        )}
                        {(item.verifiedLinks ?? []).slice(0, 3).map((linkUrl, lIdx) => {
                          if (!/^https?:\/\//i.test(linkUrl)) return null;
                          let label = linkUrl;
                          try {
                            label = new URL(linkUrl).hostname.replace(/^www\./i, '');
                          } catch {
                            label = linkUrl;
                          }
                          return (
                            <a
                              key={lIdx}
                              href={linkUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              <span>{label}</span>
                              <ArrowUpRight className="w-3 h-3" />
                            </a>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      )}

      {/* VERIFIED OPEN WEB MENTIONS & DISCUSSIONS */}
      {(showAccountsBlock || showExecutiveBlock) && result.webMentions && result.webMentions.length > 0 && (
        <section id="web-mentions" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-center gap-2">
            <MessageSquare className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Verified Open Web Intelligence ({result.webMentions.length})
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Indexed records across Wikipedia, Bluesky, Hacker News, Stack Overflow, GitHub, and Grounded Web Sources
              </p>
            </div>
          </div>

          <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            {result.webMentions.map((m, idx) => (
              <div
                key={`${m.url}-${idx}`}
                className="p-3.5 flex flex-wrap items-center justify-between gap-3 hover:bg-slate-50 dark:hover:bg-slate-800/30 transition-colors"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-semibold text-slate-800 dark:text-slate-200">{m.source}</span>
                    <span aria-hidden="true">·</span>
                    <span>{m.category}</span>
                  </div>
                  <div className="mt-0.5 text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                    {m.title}
                  </div>
                  {m.snippet && (
                    <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 truncate">
                      {m.snippet}
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <a
                    href={m.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <span>Open</span>
                    <ArrowUpRight className="w-3.5 h-3.5" />
                  </a>
                  {renderSaveButton(m.url, 'entity', `${m.source} Mention`)}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* EMAIL DETAILS */}
      {(showAccountsBlock || showNetworkBlock) && result.emailIntel && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Email Checkup
            </h3>
            <div className="flex items-center gap-2">
              <button
                onClick={() => onPivot(result.emailIntel!.localPart, 'username')}
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Hunt &ldquo;{result.emailIntel.localPart}&rdquo; Everywhere
              </button>
              <button
                onClick={() => onPivot(result.emailIntel!.domain, 'domain')}
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Inspect Website ({result.emailIntel.domain})
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
            <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950/50">
              <div className="text-xs text-slate-500 dark:text-slate-400">Can receive mail?</div>
              <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                {result.emailIntel.hasMx ? 'Yes (Active Mail Server)' : 'No Mail Server Found'}
              </div>
            </div>
            <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950/50">
              <div className="text-xs text-slate-500 dark:text-slate-400">Email Type</div>
              <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                {result.emailIntel.isDisposableCandidate
                  ? 'Temporary / Throwaway'
                  : result.emailIntel.isFreeProvider
                    ? 'Free Public Provider'
                    : 'Private / Business Domain'}
              </div>
            </div>
            <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950/50">
              <div className="text-xs text-slate-500 dark:text-slate-400">Public Avatar (Gravatar)</div>
              <div className="mt-1 font-semibold text-slate-900 dark:text-slate-100">
                {result.emailIntel.gravatarFound
                  ? result.emailIntel.gravatarDisplayName || 'Found'
                  : 'None found'}
              </div>
            </div>
          </div>

          {result.emailIntel.mxIps && result.emailIntel.mxIps.length > 0 && (
            <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Resolved Public Mail Server IPs ({result.emailIntel.mxIps.length})
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40">
                {result.emailIntel.mxIps.map((mx) => (
                  <div
                    key={`${mx.mxHost}-${mx.ip}`}
                    className="p-3 flex flex-wrap items-center justify-between gap-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {mx.ip} <span className="font-normal text-slate-500">← {mx.mxHost}</span>
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {[mx.city, mx.country, mx.asn, mx.org].filter(Boolean).join(' · ') || 'Public Mail Exchange'}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => onPivot(mx.ip, 'ip')}
                        className="px-2.5 py-1 rounded bg-blue-500/10 text-blue-600 dark:text-blue-400 font-medium hover:bg-blue-500/20"
                      >
                        Scan IP
                      </button>
                      {renderSaveButton(mx.ip, 'ip', `Mail Server (${mx.mxHost})`)}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {result.emailIntel.spfAuthorizedRanges && result.emailIntel.spfAuthorizedRanges.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Authorized Sender IP Ranges ({result.emailIntel.spfIncludes?.join(', ') || 'SPF'})
              </div>
              <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
                {result.emailIntel.spfAuthorizedRanges.map((cidr) => (
                  <span
                    key={cidr}
                    className="px-2 py-1 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300"
                  >
                    {cidr}
                  </span>
                ))}
              </div>
            </div>
          )}

          {result.emailIntel.gmailPrivacyNote && (
            <div className="p-3.5 rounded-lg border border-blue-200 dark:border-blue-900/50 bg-blue-50/70 dark:bg-blue-950/30 text-xs text-slate-700 dark:text-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <p className="leading-relaxed">{result.emailIntel.gmailPrivacyNote}</p>
              {onOpenHelperTab && (
                <button
                  type="button"
                  onClick={() => onOpenHelperTab('headers')}
                  className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 whitespace-nowrap shrink-0"
                >
                  Trace Raw Email Headers
                </button>
              )}
            </div>
          )}
        </section>
      )}

      {/* HASH DETAILS */}
      {showThreatBlock && result.hashIntel && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Hash className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              File Fingerprint Check
            </h3>
          </div>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            This looks like a <strong>{result.hashIntel.possibleTypes.join(' or ')}</strong> hash ({result.hashIntel.length} characters). Click a scanner below to check if it matches any known files or malware:
          </p>
          {result.hashIntel.knownFile?.found && (
            <div className="p-3.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-900 dark:text-emerald-200">
              <div className="font-semibold">Known Software File Match ({result.hashIntel.knownFile.source})</div>
              <div className="mt-1 font-mono">
                File: {result.hashIntel.knownFile.fileName}
                {result.hashIntel.knownFile.fileSize ? ` · ${result.hashIntel.knownFile.fileSize} bytes` : ''}
                {result.hashIntel.knownFile.productName ? ` · ${result.hashIntel.knownFile.productName}` : ''}
              </div>
            </div>
          )}
          {result.hashIntel.knownFile && !result.hashIntel.knownFile.found && (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Not found in the CIRCL NSRL known-software database. Check threat scanners below:
            </p>
          )}
          <div className="flex flex-wrap gap-2.5">
            {result.hashIntel.pivotLinks.map((link) => (
              <a
                key={link.label}
                href={link.url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 dark:bg-blue-600 text-white hover:bg-slate-800 dark:hover:bg-blue-700"
              >
                <span>Check on {link.label}</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </a>
            ))}
          </div>
        </section>
      )}

      {/* EXPANDABLE TECHNICAL DETAILS */}
      {showNetworkBlock && (result.subdomains || result.dns || result.httpSurface) && (
        <div className="space-y-3">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400 px-1">
            Dig Deeper (Optional Website Technical Details)
          </div>

          {result.subdomains && result.subdomains.length > 0 && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
              <button
                onClick={() => setShowSubdomains((v) => !v)}
                className="w-full px-5 py-4 flex items-center justify-between text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
              >
                <div>
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Related Websites &amp; Subdomains ({result.subdomains.length})
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    Other addresses belonging to {result.target} — click any to inspect it
                  </div>
                </div>
                {showSubdomains ? (
                  <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                ) : (
                  <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
                )}
              </button>

              {showSubdomains && (
                <div className="px-5 pb-5 pt-2 border-t border-slate-200 dark:border-slate-800 space-y-3">
                  <div className="relative">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={subdomainFilter}
                      onChange={(e) => setSubdomainFilter(e.target.value)}
                      placeholder="Filter subdomains..."
                      className="w-full pl-8 pr-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                  <div className="max-h-64 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800/80">
                    {filteredSubdomains.map((sub) => (
                      <div
                        key={sub.hostname}
                        className="py-2.5 flex items-center justify-between gap-3 text-xs"
                      >
                        <span className="font-mono text-slate-900 dark:text-slate-100 truncate">
                          {sub.hostname}
                        </span>
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            onClick={() => onPivot(sub.hostname, 'domain')}
                            className="px-2.5 py-1 rounded bg-blue-500/10 text-blue-600 dark:text-blue-400 font-medium hover:bg-blue-500/20"
                          >
                            Inspect
                          </button>
                          {renderSaveButton(sub.hostname, 'domain', 'Related Subdomain')}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {result.dns && result.dns.records.length > 0 && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
              <button
                onClick={() => setShowDnsDetails((v) => !v)}
                className="w-full px-5 py-4 flex items-center justify-between text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
              >
                <div>
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Server &amp; DNS Address Book ({result.dns.records.length})
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    IP addresses, mail servers, and technical DNS entries
                  </div>
                </div>
                {showDnsDetails ? (
                  <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                ) : (
                  <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
                )}
              </button>

              {showDnsDetails && (
                <div className="border-t border-slate-200 dark:border-slate-800 overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-950/40">
                        <th className="py-2.5 px-4 font-medium w-20">Kind</th>
                        <th className="py-2.5 px-4 font-medium">Value</th>
                        <th className="py-2.5 px-4 font-medium text-right w-36">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {result.dns.records.map((rec, idx) => {
                        const cleanVal = rec.data.replace(/^\d+\s+/, '').replace(/\.$/, '');
                        const canPivotIp = rec.type === 'A' || rec.type === 'AAAA';
                        const canPivotDomain = rec.type === 'MX' || rec.type === 'NS';
                        return (
                          <tr key={`${rec.type}-${idx}`}>
                            <td className="py-2.5 px-4 font-mono font-semibold text-blue-600 dark:text-blue-400">
                              {rec.type}
                            </td>
                            <td className="py-2.5 px-4 font-mono text-slate-900 dark:text-slate-100 break-all">
                              {rec.data}
                            </td>
                            <td className="py-2.5 px-4 text-right">
                              <div className="inline-flex items-center gap-2">
                                {(canPivotIp || canPivotDomain) && (
                                  <button
                                    onClick={() => onPivot(cleanVal, canPivotIp ? 'ip' : 'domain')}
                                    className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
                                  >
                                    Inspect
                                  </button>
                                )}
                                {renderSaveButton(cleanVal, canPivotIp ? 'ip' : 'domain', `DNS ${rec.type}`)}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {result.httpSurface && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
              <button
                onClick={() => setShowSecurityHeaders((v) => !v)}
                className="w-full px-5 py-4 flex items-center justify-between text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
              >
                <div>
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Website Security Settings ({securityHeadersPassed}/{securityHeadersTotal} Active)
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    {result.httpSurface.server ? `Server: ${result.httpSurface.server}` : 'Web server response'} · HTTP {result.httpSurface.statusCode}
                  </div>
                </div>
                {showSecurityHeaders ? (
                  <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                ) : (
                  <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
                )}
              </button>

              {showSecurityHeaders && (
                <div className="px-5 pb-4 pt-2 border-t border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
                  {result.httpSurface.securityHeaders.map((hdr) => (
                    <div key={hdr.name} className="py-2 flex items-center justify-between">
                      <span className="font-mono text-slate-700 dark:text-slate-300">{hdr.name}</span>
                      <span
                        className={
                          hdr.present
                            ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                            : 'text-amber-600 dark:text-amber-400 font-medium'
                        }
                      >
                        {hdr.present ? 'Active' : 'Missing'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

    </div>
  );
};

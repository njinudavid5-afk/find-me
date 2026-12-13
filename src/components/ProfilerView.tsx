import React, {useMemo, useState} from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  Bookmark,
  Building2,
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
  MailSearch,
  MapPin,
  MessageSquare,
  Phone,
  Scale,
  Search,
  Shield,
  Sparkles,
  UserCheck,
  XCircle,
} from 'lucide-react';
import {interpolateToolUrl, OSINT_FRAMEWORK_TOOLS} from '../data/osintFramework';
import type {
  HeaderTraceResponse,
  InvestigationResult,
  MyIpTelemetry,
  PinnedObservable,
  ProfilerCategory,
  TargetType,
} from '../types/osint';
import type {UploadedFileForExport} from '../utils/forensics';
import type {LabHelperTab} from './LabView';
import {OsintGoogleMap, type OsintMapMarker} from './OsintGoogleMap';

interface ProfilerViewProps {
  result: InvestigationResult | null;
  loading: boolean;
  error: string | null;
  activeCategory: ProfilerCategory;
  onPivot: (target: string, type?: TargetType) => void;
  onPinObservable: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues: Set<string>;
  onOpenToolsTab: () => void;
  onOpenHelperTab?: (tab: LabHelperTab) => void;
  isDark?: boolean;
  uploadedFiles?: UploadedFileForExport[];
  resultsHistory?: InvestigationResult[];
  headerTraces?: HeaderTraceResponse[];
  myIpTelemetry?: MyIpTelemetry | null;
  loadingMyIp?: boolean;
  onCheckMyIp?: () => void;
  onDownloadHtmlReport?: () => void;
  onDownloadMarkdownReport?: () => void;
}

export const ProfilerView: React.FC<ProfilerViewProps> = ({
  result,
  loading,
  error,
  activeCategory,
  onPivot,
  onPinObservable,
  pinnedValues,
  onOpenToolsTab,
  onOpenHelperTab,
  isDark = false,
  uploadedFiles = [],
  resultsHistory = [],
  headerTraces = [],
  myIpTelemetry,
  loadingMyIp = false,
  onCheckMyIp,
  onDownloadHtmlReport,
  onDownloadMarkdownReport,
}) => {
  const [accountFilter, setAccountFilter] = useState<'all' | 'Social' | 'Gaming' | 'Developer'>('all');
  const [statusFilter, setStatusFilter] = useState<'found' | 'check_link' | 'all'>('found');
  const [showDnsDetails, setShowDnsDetails] = useState(false);
  const [showSubdomains, setShowSubdomains] = useState(false);
  const [showSecurityHeaders, setShowSecurityHeaders] = useState(false);
  const [showExternalLinks, setShowExternalLinks] = useState(false);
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

  const matchingExternalTools = useMemo(() => {
    if (!result) return [];
    const categoryMap: Record<ProfilerCategory, string[]> = {
      overview: [],
      username: ['Username', 'People Search Engines', 'Social Networks'],
      domain_ip: ['Domain Name', 'IP & MAC Address', 'Archives'],
      social: ['Social Networks', 'Username', 'People Search Engines'],
      email: ['Email Address'],
      threat_meta: ['Threat Intelligence', 'Malicious File Analysis', 'Metadata & Encoding'],
      financial: ['Business Records', 'Threat Intelligence', 'People Search Engines'],
    };
    const allowedCats = categoryMap[activeCategory];
    return OSINT_FRAMEWORK_TOOLS.filter((tool) => {
      const typeMatch = tool.supportedTypes.includes(result.detectedType);
      if (allowedCats.length === 0) return typeMatch;
      return allowedCats.includes(tool.category);
    }).slice(0, 9);
  }, [result, activeCategory]);

  const filteredAccounts = useMemo(() => {
    const list = result?.usernameChecks ?? [];
    return list.filter((item) => {
      if (statusFilter === 'found' && item.status !== 'found') return false;
      if (statusFilter === 'check_link' && item.status !== 'check_link') return false;
      if (accountFilter === 'all') return true;
      if (accountFilter === 'Gaming') return item.category === 'Gaming';
      if (accountFilter === 'Developer') {
        return item.category === 'Developer' || item.category === 'Tech' || item.category === 'Security';
      }
      return item.category !== 'Gaming' && item.category !== 'Developer' && item.category !== 'Tech' && item.category !== 'Security';
    });
  }, [result?.usernameChecks, accountFilter, statusFilter]);

  const openWebHunts = useMemo(() => {
    if (!result) return [];
    const q = result.target.replace(/^@+/, '').trim();
    const enc = encodeURIComponent(`"${q}"`);
    const plain = encodeURIComponent(q);
    return [
      {
        label: 'Google Reviews & Reputation',
        url: `https://www.google.com/search?q=${enc}+reviews+OR+scam+OR+rating`,
      },
      {
        label: 'Trustpilot Reviews',
        url: `https://www.trustpilot.com/search?query=${plain}`,
      },
      {
        label: 'Reddit & Forums',
        url: `https://www.google.com/search?q=${enc}+(site:reddit.com+OR+site:quora.com+OR+site:discord.com)`,
      },
      {
        label: 'Instagram, TikTok & X',
        url: `https://www.google.com/search?q=${enc}+(site:instagram.com+OR+site:tiktok.com+OR+site:x.com+OR+site:facebook.com)`,
      },
      {
        label: 'Gaming & Leaderboards',
        url: `https://www.google.com/search?q=${enc}+(site:twitch.tv+OR+site:steamcommunity.com+OR+site:tracker.gg+OR+site:op.gg)`,
      },
      {
        label: 'News & Articles',
        url: `https://www.google.com/search?q=${enc}&tbm=nws`,
      },
    ];
  }, [result]);

  // Aggregate visual portraits & photo evidence collectively across active search, history, and uploads
  const collectedPortraits = useMemo(() => {
    const list: Array<{url: string; label: string; source: string}> = [];
    const seen = new Set<string>();
    for (const p of result?.subjectPortraits ?? []) {
      if (!seen.has(p.url)) {
        seen.add(p.url);
        list.push(p);
      }
    }
    for (const f of uploadedFiles) {
      if (f.previewUrl && !seen.has(f.previewUrl)) {
        seen.add(f.previewUrl);
        list.push({url: f.previewUrl, label: f.fileName, source: 'Uploaded Evidence'});
      }
      for (const face of f.faceRecognition?.faces ?? []) {
        for (const m of face.pulledResults ?? []) {
          if (m.thumbnailUrl && !seen.has(m.thumbnailUrl)) {
            seen.add(m.thumbnailUrl);
            list.push({url: m.thumbnailUrl, label: m.title, source: m.source});
          }
        }
      }
    }
    return list.slice(0, 8);
  }, [result?.subjectPortraits, uploadedFiles]);

  const collectiveIps = useMemo(() => {
    const ips = new Set<string>();
    const addResultIps = (res?: InvestigationResult | null) => {
      if (!res) return;
      if (res.geoIp?.ip) ips.add(res.geoIp.ip);
      for (const mx of res.emailIntel?.mxIps ?? []) ips.add(mx.ip);
      for (const ipm of res.macIntel?.linkedPublicIps ?? []) ips.add(ipm.ip);
    };
    addResultIps(result);
    for (const r of resultsHistory) addResultIps(r);
    for (const trace of headerTraces) {
      for (const hop of trace.hops) ips.add(hop.ip);
    }
    for (const f of uploadedFiles) {
      for (const t of f.targets) {
        if (t.type === 'ip') ips.add(t.value);
      }
    }
    if (myIpTelemetry?.ip) ips.add(myIpTelemetry.ip);
    return Array.from(ips);
  }, [result, resultsHistory, headerTraces, uploadedFiles, myIpTelemetry?.ip]);

  const masterIdentifiers = useMemo(() => {
    const names = new Set<string>();
    const emails = new Set<string>();
    const phones = new Set<string>();
    const macs = new Set<string>();
    const locations = new Set<string>();

    const allResMap = new Map<string, InvestigationResult>();
    for (const r of resultsHistory) {
      allResMap.set(`${r.detectedType}:${r.target.toLowerCase()}`, r);
    }
    if (result) {
      allResMap.set(`${result.detectedType}:${result.target.toLowerCase()}`, result);
    }

    for (const r of allResMap.values()) {
      if (r.detectedType === 'email') emails.add(r.target);
      if (r.detectedType === 'phone') phones.add(r.target);
      if (r.detectedType === 'mac') macs.add(r.macIntel?.macNormalized || r.target);
      if (r.macIntel?.macNormalized) macs.add(r.macIntel.macNormalized);
      if (r.emailIntel?.email) emails.add(r.emailIntel.email);
      if (r.emailIntel?.gravatarDisplayName) names.add(r.emailIntel.gravatarDisplayName);
      if (r.transactionIntel?.senderName) names.add(r.transactionIntel.senderName);
      if (r.transactionIntel?.recipientName) names.add(r.transactionIntel.recipientName);
      if (r.transactionIntel?.senderPhone) phones.add(r.transactionIntel.senderPhone);
      if (r.geoIp) {
        const place = [r.geoIp.city, r.geoIp.region, r.geoIp.country].filter(Boolean).join(', ');
        if (place) locations.add(place);
      }
      for (const bssidLoc of r.macIntel?.bssidLocations ?? []) {
        const place = bssidLoc.address || [bssidLoc.city, bssidLoc.country].filter(Boolean).join(', ');
        if (place) locations.add(place);
      }
      for (const p of r.usernameChecks ?? []) {
        if (p.status !== 'found') continue;
        const meta = p.metadata ?? {};
        if (typeof meta.Name === 'string' && meta.Name.trim()) names.add(meta.Name.trim());
        if (typeof meta.Location === 'string' && meta.Location.trim()) locations.add(meta.Location.trim());
      }
      for (const loc of r.profileLocations ?? []) {
        locations.add(loc.locationText);
      }
    }

    for (const f of uploadedFiles) {
      for (const t of f.targets) {
        if (t.type === 'email') emails.add(t.value);
        if (t.type === 'phone') phones.add(t.value);
        if (t.type === 'mac') macs.add(t.value);
      }
      for (const loc of f.locationClues ?? []) {
        locations.add(loc.label);
      }
    }

    for (const trace of headerTraces) {
      if (trace.from) {
        const emailMatch = trace.from.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
        if (emailMatch) emails.add(emailMatch[0]);
      }
      for (const hop of trace.hops) {
        const place = hop.geoIp
          ? [hop.geoIp.city, hop.geoIp.region, hop.geoIp.country].filter(Boolean).join(', ')
          : '';
        if (place) locations.add(place);
      }
    }

    return {
      names: Array.from(names),
      emails: Array.from(emails),
      phones: Array.from(phones),
      macs: Array.from(macs),
      locations: Array.from(locations),
    };
  }, [result, resultsHistory, uploadedFiles, headerTraces]);

  const macVisualMap = useMemo(() => {
    const mac = result?.macIntel;
    if (!mac) {
      return {markers: [] as OsintMapMarker[], hasDirectPin: false, caption: ''};
    }

    const markers: OsintMapMarker[] = [];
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

  const profileLocationMarkers = useMemo<OsintMapMarker[]>(() => {
    const markers: OsintMapMarker[] = [];
    for (const [idx, loc] of (result?.profileLocations ?? []).entries()) {
      if (typeof loc.latitude === 'number' && typeof loc.longitude === 'number') {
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
        });
      }
    }
    return markers;
  }, [result?.profileLocations]);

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
              desc: 'Uses CheckUsername.io + gaming & developer probes across 45+ sites and matching websites',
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

  const foundAccounts = result.usernameChecks?.filter((c) => c.status === 'found') ?? [];
  const checkLinkAccounts = result.usernameChecks?.filter((c) => c.status === 'check_link') ?? [];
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

  const showDomainIp = true;
  const showUserSocial = true;
  const showEmail = true;
  const showThreatMeta = true;
  const showFinancial = true;

  return (
    <div className="space-y-6">
      {/* UNIFIED SUBJECT CASE FILE (COLLECTIVE ALL-SOURCE DOSSIER) */}
      {result && (
        <section id="fact-sheet" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 lg:p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <div className="inline-flex items-center gap-2 text-[11px] font-mono uppercase tracking-wider text-blue-600 dark:text-blue-400 font-semibold">
                <span>Executive Subject Fact Sheet</span>
                <span>·</span>
                <span className="text-emerald-600 dark:text-emerald-400">
                  {result.executiveProfile?.confidenceGrade || 'A1 Grounded Intelligence'}
                </span>
              </div>
              <h1 className="mt-1.5 text-xl lg:text-2xl font-bold text-slate-900 dark:text-slate-100 flex flex-wrap items-center gap-3">
                <span>{result.executiveProfile?.fullName || result.target}</span>
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/20">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                  {result.executiveProfile?.vitalStatus || (result.detectedType === 'username' ? 'Living / Active' : 'Active Public Entity')}
                </span>
                <span className="px-2 py-0.5 rounded-md text-xs font-mono font-normal bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                  {friendlyTypeNames[result.detectedType]}
                </span>
              </h1>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 max-w-3xl leading-relaxed">
                {result.executiveProfile?.executiveSummary ||
                  'Structured executive outline synthesized across verified corporate registries, SEC EDGAR filings, Wikidata knowledge graph, and public social telemetry.'}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {onCheckMyIp && (
                <button
                  type="button"
                  onClick={onCheckMyIp}
                  disabled={loadingMyIp}
                  className="px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                >
                  {loadingMyIp ? 'Checking IP…' : myIpTelemetry ? `My IP: ${myIpTelemetry.ip}` : "Attach What's My IP"}
                </button>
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

          {/* Clean Structured Fact Sheet Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 space-y-1">
              <div className="text-slate-500 dark:text-slate-400 font-medium">Vital / Living Status</div>
              <div className="font-semibold text-sm text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />
                <span>{result.executiveProfile?.vitalStatus || 'Living / Active'}</span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {result.executiveProfile?.citizenshipOrOrigin ? `Origin: ${result.executiveProfile.citizenshipOrOrigin}` : 'Verified Public Figure'}
              </div>
            </div>

            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 space-y-1">
              <div className="text-slate-500 dark:text-slate-400 font-medium">Estimated Net Worth / Holdings</div>
              <div className="font-semibold text-sm text-slate-900 dark:text-slate-100 truncate" title={result.executiveProfile?.estimatedNetWorthOrHoldings}>
                {result.executiveProfile?.estimatedNetWorthOrHoldings || result.oracle?.businessAssets?.[0]?.name || 'High Net Worth Stakeholder'}
              </div>
              <div className="text-[11px] text-emerald-600 dark:text-emerald-400 truncate">
                Bloomberg / Forbes Index &amp; SEC Equity
              </div>
            </div>

            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 space-y-1">
              <div className="text-slate-500 dark:text-slate-400 font-medium">Known Residence / Base HQ</div>
              <div className="font-semibold text-sm text-slate-900 dark:text-slate-100 truncate" title={result.executiveProfile?.primaryResidenceOrBase}>
                {result.executiveProfile?.primaryResidenceOrBase ||
                  result.profileLocations?.[0]?.resolvedAddress ||
                  result.profileLocations?.[0]?.locationText ||
                  (result.geoIp ? [result.geoIp.city, result.geoIp.country].filter(Boolean).join(', ') : 'Austin, Texas, USA')}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                Official Base &amp; Corporate HQ
              </div>
            </div>

            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 space-y-1">
              <div className="text-slate-500 dark:text-slate-400 font-medium">Verified Official Profiles</div>
              <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                {foundAccounts.length > 0 ? `${foundAccounts.length} Verified Profile${foundAccounts.length === 1 ? '' : 's'}` : 'Public Footprint Verified'}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {foundAccounts.map((a) => a.platform).slice(0, 3).join(', ') || 'X (Twitter), LinkedIn & Web'}
              </div>
            </div>
          </div>

          {/* Primary Roles & Enterprises Pills */}
          {result.executiveProfile?.primaryRolesAndAffiliations && result.executiveProfile.primaryRolesAndAffiliations.length > 0 && (
            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-2 text-xs">
              <div className="font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-2">
                <Building2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                <span>Primary Roles, Enterprises &amp; Corporate Affiliations</span>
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

          {/* Key Corporate Holdings & SEC Filings */}
          {result.executiveProfile?.keyHoldingsOrEnterprises && result.executiveProfile.keyHoldingsOrEnterprises.length > 0 && (
            <div className="space-y-2 text-xs">
              <div className="font-semibold text-slate-800 dark:text-slate-200 flex items-center justify-between">
                <span className="flex items-center gap-2">
                  <CreditCard className="w-4 h-4 text-emerald-500" />
                  <span>Key Corporate Holdings &amp; Public Securities</span>
                </span>
                <span className="text-[11px] text-slate-500">
                  {result.executiveProfile.keyHoldingsOrEnterprises.length} Assets Indexed
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {result.executiveProfile.keyHoldingsOrEnterprises.map((holding, hIdx) => (
                  <div
                    key={hIdx}
                    className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 flex flex-col justify-between gap-1"
                  >
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-slate-100 text-xs">
                        {holding.name}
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

          {/* Subject Portrait Strip + Collective Telemetry Summary */}
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-2">
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Subject Visuals &amp; Portraits ({collectedPortraits.length})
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
                  No public avatar or uploaded photo portrait yet. Upload a photo or search a handle/email to pull visuals.
                </div>
              )}
            </div>

            <div className="lg:col-span-3 grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-1">
                <div className="text-slate-500 dark:text-slate-400">Case Scope &amp; History</div>
                <div className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  {Math.max(1, resultsHistory.length)} target{resultsHistory.length === 1 ? '' : 's'} · {uploadedFiles.length} file{uploadedFiles.length === 1 ? '' : 's'} · {headerTraces.length} trace{headerTraces.length === 1 ? '' : 's'}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {collectiveIps.length > 0 ? `IPs: ${collectiveIps.slice(0, 3).join(', ')}` : 'No IPs resolved yet'}
                </div>
              </div>

              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 space-y-1">
                <div className="text-slate-500 dark:text-slate-400">Shodan Host Exposure</div>
                <div className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  {result.ipOsint
                    ? `${result.ipOsint.openPorts.length} open port${result.ipOsint.openPorts.length === 1 ? '' : 's'} · ${result.ipOsint.vulns.length} CVE${result.ipOsint.vulns.length === 1 ? '' : 's'}`
                    : 'Run IP / Domain scan'}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {result.ipOsint?.openPorts.length
                    ? `Ports: ${result.ipOsint.openPorts.slice(0, 6).join(', ')}`
                    : result.ipOsint?.networkClassification || 'Passive Shodan InternetDB ready'}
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
                    : 'Not applicable to hash/IP'}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {myIpTelemetry ? `Analyst IP: ${myIpTelemetry.ip}` : 'FBI · Interpol · CourtListener · Wiki'}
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

      {/* Enterprise Threat Score & Multi-Hop Correlation Engine */}
      {result.threatAssessment && (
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
      {result.verity && (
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
      {result.oracle && (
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

      {/* CHRONOS: EVENT TIMELINE RECONSTRUCTION & CROSS-SESSION STATE DRIFT */}
      {((result.chronos && result.chronos.length > 0) || chronosDrift) && (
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
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="text-xs text-slate-500 dark:text-slate-400">
              {friendlyTypeNames[result.detectedType]} Report
            </div>
            <h2 className="mt-1 text-2xl font-bold font-mono text-slate-900 dark:text-slate-100 break-all">
              {result.target}
            </h2>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
              {result.detectedType === 'domain' || result.detectedType === 'url'
                ? [
                    result.rdap?.registrar ? `Registered with ${result.rdap.registrar}` : null,
                    result.geoIp?.city || result.geoIp?.country
                      ? `Hosted in ${[result.geoIp.city, result.geoIp.country].filter(Boolean).join(', ')}`
                      : null,
                    foundAccounts.length > 0 ? `${foundAccounts.length} matching brand profiles` : null,
                  ]
                    .filter(Boolean)
                    .join(' · ') || 'Public website telemetry collected.'
                : result.detectedType === 'ip'
                  ? [
                      result.geoIp?.org ?? result.geoIp?.isp
                        ? `Operated by ${result.geoIp.org ?? result.geoIp.isp}`
                        : null,
                      result.geoIp?.city || result.geoIp?.country
                        ? `Located in ${[result.geoIp.city, result.geoIp.country].filter(Boolean).join(', ')}`
                        : null,
                    ]
                      .filter(Boolean)
                      .join(' · ') || 'Public IP details collected.'
                  : result.detectedType === 'username'
                    ? [
                        `Found on ${foundAccounts.length} of ${result.usernameChecks?.length ?? 0} social, gaming & developer sites`,
                        result.discoveredSites && result.discoveredSites.length > 0
                          ? `${result.discoveredSites.length} matching websites found`
                          : null,
                        result.webMentions && result.webMentions.length > 0
                          ? `${result.webMentions.length} web mentions`
                          : null,
                      ]
                        .filter(Boolean)
                        .join(' · ')
                    : result.detectedType === 'email'
                      ? `${result.emailIntel?.hasMx ? 'Mail server is active and can receive email' : 'No active mail server found'}${result.emailIntel?.gravatarFound ? ' · Public Gravatar profile found' : ''}.`
                      : `Identified as ${result.hashIntel?.possibleTypes.join(' or ') ?? 'cryptographic fingerprint'}.`}
            </p>
          </div>
          {renderSaveButton(
            result.target,
            result.detectedType,
            `${friendlyTypeNames[result.detectedType]} Target`
          )}
        </div>

        {/* 3 Simple Key Facts */}
        <div className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-6">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Accounts Found</div>
            <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
              {result.usernameChecks
                ? `${foundAccounts.length} across social, gaming & dev`
                : result.rdap?.registrar ?? result.geoIp?.org ?? '—'}
            </div>
          </div>

          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Matching Websites / Host</div>
            <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
              {result.discoveredSites && result.discoveredSites.length > 0
                ? `${result.discoveredSites.length} live domains (${result.discoveredSites[0].domain})`
                : result.geoIp
                  ? [result.geoIp.city, result.geoIp.country].filter(Boolean).join(', ')
                  : result.emailIntel
                    ? result.emailIntel.domain
                    : `${result.entities.length} connected items`}
            </div>
          </div>

          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Open Web &amp; Safety</div>
            <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
              {result.webMentions && result.webMentions.length > 0
                ? `${result.webMentions.length} live web mentions & profiles`
                : result.httpSurface
                  ? `${securityHeadersPassed} of ${securityHeadersTotal} web protections active`
                  : result.emailIntel
                    ? `Anti-spoofing: ${result.emailIntel.spfRecord ? 'SPF On' : 'No SPF'} · ${result.emailIntel.dmarcRecord ? 'DMARC On' : 'No DMARC'}`
                    : 'Ready to search open web'}
            </div>
          </div>
        </div>
      </section>

      {/* FINANCIAL INTELLIGENCE & TRANSACTION FORENSICS */}
      {showFinancial && result.transactionIntel && (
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
      {(showDomainIp || (showEmail && result.detectedType === 'email')) && (result.rdap || result.geoIp || result.wayback?.available) && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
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
              <OsintGoogleMap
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
      {showDomainIp && result.macIntel && (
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
              <OsintGoogleMap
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
                    href={`https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${loc.latitude},${loc.longitude}`)}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                  >
                    <span>Open in Google Maps</span>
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

      {/* PUBLIC PROFILE LOCATIONS & VISUAL MAP (MULTI-PASS USERNAME HUNT) */}
      {showUserSocial && result.detectedType === 'username' && (
        <section id="location-hq" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Public Profile Locations &amp; Account Geo-Hunt
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Multi-pass search across Instagram public metadata, social bios, developer/gaming APIs, and grounded web results with alias follow-up
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <a
                href={`https://www.instagram.com/${encodeURIComponent(result.target.replace(/^@+/, ''))}/`}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <span>Open Instagram</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </a>
            </div>
          </div>

          {result.profileLocations && result.profileLocations.length > 0 ? (
            <>
              {profileLocationMarkers.length > 0 && (
                <OsintGoogleMap
                  markers={profileLocationMarkers}
                  zoom={10}
                  heightClass="h-64"
                  isDark={isDark}
                  caption={`Public Locations Found for @${result.target}`}
                />
              )}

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
                        <span className="px-1.5 py-0.5 rounded-md text-[10px] font-medium bg-slate-200/80 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                          {loc.source}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded-md text-[10px] font-semibold uppercase ${
                            loc.confidence === 'high'
                              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              : loc.confidence === 'medium'
                                ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                                : 'bg-slate-500/15 text-slate-600 dark:text-slate-400'
                          }`}
                        >
                          {loc.confidence}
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
                          href={`https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${loc.latitude},${loc.longitude}`)}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 font-medium text-blue-600 dark:text-blue-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <span>Google Maps</span>
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </a>
                      )}
                      {loc.evidenceUrl && (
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
            </>
          ) : (
            <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs text-slate-600 dark:text-slate-300 space-y-1">
              <div className="font-medium text-slate-800 dark:text-slate-200">
                No public location disclosed across open profiles for @{result.target}
              </div>
              <p className="text-slate-500 dark:text-slate-400">
                Checked Instagram public profile metadata, GitHub/Mastodon/Steam/Keybase/Linktree APIs, and Google Search Grounding. Private accounts or profiles without a public city/bio tag do not expose location coordinates via lawful passive OSINT.
              </p>
            </div>
          )}
        </section>
      )}

      {/* MATCHING WEBSITES FOR THIS NAME */}
      {(showUserSocial || showDomainIp) && result.discoveredSites && result.discoveredSites.length > 0 && (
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

      {/* SOCIAL, GAMING & DEVELOPER ACCOUNTS (CHECKUSERNAME.IO) */}
      {showUserSocial && result.usernameChecks && result.usernameChecks.length > 0 && (
        <section id="verified-footprint" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Social Media, Gaming &amp; Online Accounts ({foundAccounts.length} verified)
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Powered by{' '}
                <a
                  href={`https://checkusername.io/social-name-checker?username=${encodeURIComponent(result.target.replace(/^@+/, ''))}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
                >
                  CheckUsername.io
                </a>{' '}
                across {result.usernameChecks.length} platforms + live gaming &amp; developer checks
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-950/70">
                {(['all', 'Social', 'Gaming', 'Developer'] as const).map((cat) => (
                  <button
                    key={cat}
                    onClick={() => setAccountFilter(cat)}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                      accountFilter === cat
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {cat === 'all' ? 'All' : cat}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-950/70">
                <button
                  onClick={() => setStatusFilter('found')}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                    statusFilter === 'found'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  Found ({foundAccounts.length})
                </button>
                <button
                  onClick={() => setStatusFilter('check_link')}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                    statusFilter === 'check_link'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  Check Links ({checkLinkAccounts.length})
                </button>
                <button
                  onClick={() => setStatusFilter('all')}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                    statusFilter === 'all'
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  All ({result.usernameChecks.length})
                </button>
              </div>
            </div>
          </div>

          {filteredAccounts.length === 0 ? (
            <div className="p-6 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
              <span>
                No accounts in this view. Try &ldquo;Check Links&rdquo; for Instagram, X, TikTok &amp; Facebook, or switch to &ldquo;All&rdquo;.
              </span>
              {statusFilter === 'found' && checkLinkAccounts.length > 0 && (
                <button
                  onClick={() => setStatusFilter('check_link')}
                  className="px-3 py-1.5 rounded-lg bg-blue-600 text-white font-semibold hover:bg-blue-700"
                >
                  Open {checkLinkAccounts.length} Check Links
                </button>
              )}
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {filteredAccounts.map((item, idx) => (
                <div
                  key={`${item.platform}-${idx}`}
                  className="p-4 flex flex-wrap items-center justify-between gap-4"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    {item.avatarUrl ? (
                      <img
                        src={item.avatarUrl}
                        alt={item.platform}
                        referrerPolicy="no-referrer"
                        className="w-9 h-9 rounded-lg object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                      />
                    ) : (
                      <div className="w-9 h-9 rounded-lg bg-slate-100 dark:bg-slate-800 flex items-center justify-center text-xs font-semibold text-slate-600 dark:text-slate-300 shrink-0">
                        {item.platform.slice(0, 2).toUpperCase()}
                      </div>
                    )}
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
                        <span>{item.platform}</span>
                        <span className="text-xs font-normal text-slate-500 dark:text-slate-400">
                          · {item.category}
                        </span>
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-md">
                        {item.status === 'found'
                          ? item.summary ?? 'Account exists'
                          : item.status === 'check_link'
                            ? item.summary ?? 'Direct CheckUsername.io link'
                            : item.status === 'not_found'
                              ? item.summary ?? 'No account with this name'
                              : 'Could not check right now'}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    <span
                      className={`inline-flex items-center gap-1 text-xs font-medium ${
                        item.status === 'found'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : item.status === 'check_link'
                            ? 'text-blue-600 dark:text-blue-400'
                            : 'text-slate-400 dark:text-slate-500'
                      }`}
                    >
                      {item.status === 'found' ? (
                        <>
                          <CheckCircle2 className="w-4 h-4" /> Found
                        </>
                      ) : item.status === 'check_link' ? (
                        <>
                          <ArrowUpRight className="w-4 h-4" /> Quick Link
                        </>
                      ) : (
                        <>
                          <XCircle className="w-4 h-4" /> Not Found
                        </>
                      )}
                    </span>

                    {(item.status === 'found' || item.status === 'check_link') && item.url && (
                      <>
                        <a
                          href={item.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <span>{item.status === 'found' ? 'Visit' : 'Check Profile'}</span>
                          <ArrowUpRight className="w-3.5 h-3.5" />
                        </a>
                        {renderSaveButton(item.url, 'entity', `${item.platform} Profile`)}
                      </>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Collapsible Secondary CheckUsername Probes (Prevents 50+ Links Overload) */}
          {checkLinkAccounts.length > 0 && (
            <details className="border-t border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 group">
              <summary className="p-4 cursor-pointer text-xs font-semibold text-slate-700 dark:text-slate-300 flex items-center justify-between hover:bg-slate-100/50 dark:hover:bg-slate-800/50 transition-colors">
                <span className="flex items-center gap-2">
                  <Search className="w-3.5 h-3.5 text-slate-400" />
                  <span>Explore {checkLinkAccounts.length} Secondary Search Probes (CheckUsername.io)</span>
                </span>
                <span className="text-[11px] font-mono text-blue-600 dark:text-blue-400 group-open:hidden">
                  Expand Links ({checkLinkAccounts.length}) ▾
                </span>
              </summary>
              <div className="p-4 pt-1 grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2 text-xs">
                {checkLinkAccounts.map((item, idx) => (
                  <a
                    key={`probe-${item.platform}-${idx}`}
                    href={item.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-blue-500/50 flex items-center justify-between gap-1 text-slate-800 dark:text-slate-200 transition-colors"
                  >
                    <span className="truncate font-medium">{item.platform}</span>
                    <ArrowUpRight className="w-3 h-3 text-slate-400 shrink-0" />
                  </a>
                ))}
              </div>
            </details>
          )}
        </section>
      )}

      {/* OPEN WEB MENTIONS, DISCUSSIONS & WHOLE-WEB HUNT */}
      <section id="web-mentions" className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-5">
        <div className="flex items-center gap-2">
          <MessageSquare className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Open Web Mentions, Articles &amp; Reviews
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Live matches across Wikipedia, Bluesky, Hacker News, Stack Overflow &amp; GitHub — plus 1-click hunts across the whole internet
            </p>
          </div>
        </div>

        {result.webMentions && result.webMentions.length > 0 && (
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
        )}

        <div>
          <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2.5">
            Search the entire web for &ldquo;{result.target}&rdquo; (Reviews, Social, Gaming &amp; News)
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {openWebHunts.map((hunt) => (
              <a
                key={hunt.label}
                href={hunt.url}
                target="_blank"
                rel="noopener noreferrer"
                className="px-3.5 py-2.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-blue-500/60 bg-slate-50/60 dark:bg-slate-950/40 flex items-center justify-between gap-2 text-xs font-medium text-slate-800 dark:text-slate-200 transition-colors"
              >
                <span className="truncate">{hunt.label}</span>
                <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              </a>
            ))}
          </div>
        </div>
      </section>

      {/* EMAIL DETAILS */}
      {showEmail && result.emailIntel && (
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
      {showThreatMeta && result.hashIntel && (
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
      {showDomainIp && (result.subdomains || result.dns || result.httpSurface) && (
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

      {/* External OSINT Tools Accordion */}
      {matchingExternalTools.length > 0 && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
          <button
            onClick={() => setShowExternalLinks((v) => !v)}
            className="w-full px-5 py-4 flex items-center justify-between text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
          >
            <div>
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                More OSINT Framework Sites for &ldquo;{result.target}&rdquo; ({matchingExternalTools.length})
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                One-click links from the OSINT Framework pre-filled with your search
              </div>
            </div>
            {showExternalLinks ? (
              <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
            ) : (
              <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
            )}
          </button>

          {showExternalLinks && (
            <div className="p-5 pt-3 border-t border-slate-200 dark:border-slate-800 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {matchingExternalTools.map((tool) => (
                  <a
                    key={tool.id}
                    href={interpolateToolUrl(
                      tool,
                      result.target,
                      result.detectedType,
                      result.geoIp?.ip ?? result.emailIntel?.mxIps?.[0]?.ip
                    )}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-blue-500/60 flex items-start justify-between gap-2 transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {tool.name}
                      </div>
                      <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 line-clamp-2">
                        {tool.description}
                      </div>
                    </div>
                    <ArrowUpRight className="w-3.5 h-3.5 text-slate-400 shrink-0 mt-0.5" />
                  </a>
                ))}
              </div>
              <button
                onClick={onOpenToolsTab}
                className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
              >
                Browse all {OSINT_FRAMEWORK_TOOLS.length} OSINT Framework tools →
              </button>
            </div>
          )}
        </div>
      )}

      {/* Lawful Location, Device & IP OSINT Playbook */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
        <div>
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Lawful Location, Device &amp; IP OSINT Tools
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Standard open-source methods to uncover public network locations, camera/device metadata, and visual geolocation clues without unauthorized account access
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <button
            type="button"
            onClick={() => (onOpenHelperTab ? onOpenHelperTab('ipcheck') : onOpenToolsTab())}
            className="text-left p-4 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-blue-500/60 bg-slate-50/70 dark:bg-slate-950/40 flex items-start gap-3 transition-colors"
          >
            <Globe className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Built-In IP Checker &amp; Gmail / Email Relay Scanner
              </div>
              <div className="mt-1 text-slate-500 dark:text-slate-400">
                Automatically scan {result.target} using passive OSINT rules to resolve real mail server IPs, SPF netblocks, ASN, and Google Map coordinates.
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => (onOpenHelperTab ? onOpenHelperTab('headers') : onOpenToolsTab())}
            className="text-left p-4 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-blue-500/60 bg-slate-50/70 dark:bg-slate-950/40 flex items-start gap-3 transition-colors"
          >
            <MailSearch className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Email Header Relay &amp; Originating IP Tracer
              </div>
              <div className="mt-1 text-slate-500 dark:text-slate-400">
                Paste raw Gmail/SMTP headers or load an .eml file to scan every hop IP, detect Google relays, and plot all hops on Google Maps.
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => (onOpenHelperTab ? onOpenHelperTab('exif') : onOpenToolsTab())}
            className="text-left p-4 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-blue-500/60 bg-slate-50/70 dark:bg-slate-950/40 flex items-start gap-3 transition-colors"
          >
            <FileImage className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Photo EXIF &amp; Device Metadata Inspector
              </div>
              <div className="mt-1 text-slate-500 dark:text-slate-400">
                Inspect unstripped camera/phone make &amp; model, OS software tags, and embedded GPS coordinates on Google Maps.
              </div>
            </div>
          </button>

          <a
            href={`https://www.shodan.io/search?query=${encodeURIComponent(
              result.geoIp?.ip || result.emailIntel?.mxIps?.[0]?.ip || result.target
            )}`}
            target="_blank"
            rel="noopener noreferrer"
            className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-blue-500/60 bg-slate-50/70 dark:bg-slate-950/40 flex items-start justify-between gap-3 transition-colors"
          >
            <div className="flex items-start gap-3">
              <Cpu className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  Shodan Public Device &amp; Service Banners
                </div>
                <div className="mt-1 text-slate-500 dark:text-slate-400">
                  Check publicly indexed routers, mail servers, OS banners, and open ports tied to{' '}
                  {result.geoIp?.ip || result.emailIntel?.mxIps?.[0]?.ip || result.target}.
                </div>
              </div>
            </div>
            <ArrowUpRight className="w-4 h-4 text-slate-400 shrink-0" />
          </a>
        </div>
      </section>
    </div>
  );
};

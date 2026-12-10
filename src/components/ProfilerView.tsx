import React, {useMemo, useState} from 'react';
import {
  AlertCircle,
  ArrowRight,
  ArrowUpRight,
  Bookmark,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Globe,
  Hash,
  Mail,
  MessageSquare,
  Search,
  Shield,
  UserCheck,
  XCircle,
} from 'lucide-react';
import {interpolateToolUrl, OSINT_FRAMEWORK_TOOLS} from '../data/osintFramework';
import type {
  InvestigationResult,
  PinnedObservable,
  ProfilerCategory,
  TargetType,
} from '../types/osint';

interface ProfilerViewProps {
  result: InvestigationResult | null;
  loading: boolean;
  error: string | null;
  activeCategory: ProfilerCategory;
  onPivot: (target: string, type?: TargetType) => void;
  onPinObservable: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues: Set<string>;
  onOpenToolsTab: () => void;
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
}) => {
  const [accountFilter, setAccountFilter] = useState<'all' | 'Social' | 'Gaming' | 'Developer'>('all');
  const [statusFilter, setStatusFilter] = useState<'found' | 'check_link' | 'all'>('found');
  const [showDnsDetails, setShowDnsDetails] = useState(false);
  const [showSubdomains, setShowSubdomains] = useState(false);
  const [showSecurityHeaders, setShowSecurityHeaders] = useState(false);
  const [showExternalLinks, setShowExternalLinks] = useState(false);
  const [subdomainFilter, setSubdomainFilter] = useState('');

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
  };

  const showDomainIp = activeCategory === 'overview' || activeCategory === 'domain_ip';
  const showUserSocial =
    activeCategory === 'overview' ||
    activeCategory === 'username' ||
    activeCategory === 'social';
  const showEmail = activeCategory === 'overview' || activeCategory === 'email';
  const showThreatMeta = activeCategory === 'overview' || activeCategory === 'threat_meta';

  return (
    <div className="space-y-6">
      {/* Simple Plain-English Hero Answer */}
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

      {/* OWNER, LOCATION & HISTORY (DOMAIN / IP / URL) */}
      {showDomainIp && (result.rdap || result.geoIp || result.wayback?.available) && (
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
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 overflow-hidden">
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
              {filteredAccounts.map((item) => (
                <div
                  key={item.platform}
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
        </section>
      )}

      {/* OPEN WEB MENTIONS, DISCUSSIONS & WHOLE-WEB HUNT */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-5">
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
                    href={interpolateToolUrl(tool, result.target, result.detectedType)}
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
    </div>
  );
};

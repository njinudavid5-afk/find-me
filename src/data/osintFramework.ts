import type {FrameworkTool, TargetType} from '../types/osint';

export const FRAMEWORK_CATEGORIES = [
  'Username',
  'Email Address',
  'Domain Name',
  'IP & MAC Address',
  'Social Networks',
  'People Search Engines',
  'Telephone Numbers',
  'Images / Videos / Docs',
  'Geolocation Tools / Maps',
  'Search Engines',
  'Archives',
  'Public & Business Records',
  'Transportation',
  'Digital Currency',
  'Threat Intelligence',
  'Malicious File Analysis',
  'Exploits & Advisories',
  'Dark Web',
  'Metadata & Encoding',
  'OPSEC & Documentation',
] as const;

export const OSINT_FRAMEWORK_TOOLS: FrameworkTool[] = [
  // Username
  {
    id: 'checkusername-io',
    name: 'CheckUsername.io',
    category: 'Username',
    subcategory: 'Username Search Engines',
    description: 'Check username availability and social profile links across 40+ platforms.',
    urlTemplate: 'https://checkusername.io/social-name-checker?username={username}',
    supportedTypes: ['username'],
  },
  {
    id: 'namechk',
    name: 'Namechk',
    category: 'Username',
    subcategory: 'Username Search Engines',
    description: 'Check handle availability across dozens of social platforms and domain TLDs.',
    urlTemplate: 'https://namechk.com/',
    supportedTypes: ['username'],
  },
  {
    id: 'whatsmyname',
    name: 'WhatsMyName Web',
    category: 'Username',
    subcategory: 'Username Search Engines',
    description: 'Community-maintained username enumeration across 500+ websites.',
    urlTemplate: 'https://whatsmyname.app/',
    supportedTypes: ['username'],
  },
  {
    id: 'instantusername',
    name: 'Instant Username Search',
    category: 'Username',
    subcategory: 'Username Search Engines',
    description: 'Real-time availability check across major social & developer networks.',
    urlTemplate: 'https://instantusername.com/?q={username}',
    supportedTypes: ['username'],
  },
  {
    id: 'sherlock-project',
    name: 'Sherlock CLI Reference',
    category: 'Username',
    subcategory: 'Specific Sites & CLI',
    description: 'Open-source Python tool for hunting down social media accounts by username.',
    urlTemplate: 'https://github.com/sherlock-project/sherlock',
    supportedTypes: ['username'],
  },
  {
    id: 'github-user',
    name: 'GitHub Profile & Commits',
    category: 'Username',
    subcategory: 'Developer Footprint',
    description: 'Inspect repositories, public activity, gists, and commit email metadata.',
    urlTemplate: 'https://github.com/{username}',
    supportedTypes: ['username'],
  },
  {
    id: 'keybase-io',
    name: 'Keybase Identity Proofs',
    category: 'Username',
    subcategory: 'Cryptographic Identity',
    description: 'Verify PGP keys and cryptographically linked social accounts.',
    urlTemplate: 'https://keybase.io/{username}',
    supportedTypes: ['username'],
  },

  // Email Address
  {
    id: 'epieos',
    name: 'Epieos Email Lookup',
    category: 'Email Address',
    subcategory: 'Email Search',
    description: 'Discover linked Google, Gravatar, and public service profiles from an email.',
    urlTemplate: 'https://epieos.com/',
    supportedTypes: ['email'],
  },
  {
    id: 'hibp',
    name: 'Have I Been Pwned',
    category: 'Email Address',
    subcategory: 'Breach Data',
    description: 'Check whether an email address appears in verified public data breaches.',
    urlTemplate: 'https://haveibeenpwned.com/account/{email}',
    supportedTypes: ['email'],
  },
  {
    id: 'hunter-io',
    name: 'Hunter.io Domain Patterns',
    category: 'Email Address',
    subcategory: 'Email Search',
    description: 'Identify corporate email naming formats and publicly indexed addresses.',
    urlTemplate: 'https://hunter.io/search/{domain}',
    supportedTypes: ['domain', 'email'],
    registrationRequired: true,
  },
  {
    id: 'mxtoolbox-email',
    name: 'MXToolbox SuperTool',
    category: 'Email Address',
    subcategory: 'Mail Verification',
    description: 'Inspect MX records, SPF/DMARC compliance, and SMTP diagnostics.',
    urlTemplate: 'https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{domain}',
    supportedTypes: ['domain', 'email'],
  },
  {
    id: 'hudson-rock',
    name: 'Hudson Rock Cavalier',
    category: 'Email Address',
    subcategory: 'Infostealer Intel',
    description: 'Check if an email or domain has exposure in infostealer telemetry.',
    urlTemplate: 'https://www.hudsonrock.com/threat-intelligence-cybercrime-tools',
    supportedTypes: ['email', 'domain'],
  },

  // Domain Name
  {
    id: 'crt-sh',
    name: 'crt.sh Certificate Search',
    category: 'Domain Name',
    subcategory: 'Certificate Transparency',
    description: 'Enumerate subdomains and TLS certificates logged in CT logs.',
    urlTemplate: 'https://crt.sh/?q=%25.{domain}',
    supportedTypes: ['domain'],
  },
  {
    id: 'securitytrails',
    name: 'SecurityTrails DNS History',
    category: 'Domain Name',
    subcategory: 'DNS & Passive DNS',
    description: 'Examine historical DNS records, subdomains, and associated domains.',
    urlTemplate: 'https://securitytrails.com/domain/{domain}/dns',
    supportedTypes: ['domain'],
    registrationRequired: true,
  },
  {
    id: 'dnsdumpster',
    name: 'DNSDumpster',
    category: 'Domain Name',
    subcategory: 'Domain Reconnaissance',
    description: 'Map visible host records, MX/NS topology, and attack surface.',
    urlTemplate: 'https://dnsdumpster.com/',
    supportedTypes: ['domain'],
  },
  {
    id: 'icann-lookup',
    name: 'ICANN RDAP Lookup',
    category: 'Domain Name',
    subcategory: 'Whois Records',
    description: 'Official authoritative RDAP registration and registrar record query.',
    urlTemplate: 'https://lookup.icann.org/en/lookup?name={domain}',
    supportedTypes: ['domain'],
  },
  {
    id: 'urlscan',
    name: 'urlscan.io',
    category: 'Domain Name',
    subcategory: 'Web Sandbox & Reputation',
    description: 'Inspect rendered DOM snapshots, outbound network calls, and ASN links.',
    urlTemplate: 'https://urlscan.io/search/#domain:{domain}',
    supportedTypes: ['domain', 'url', 'ip'],
  },
  {
    id: 'builtwith',
    name: 'BuiltWith Technology Profile',
    category: 'Domain Name',
    subcategory: 'Analytics & Tech Stack',
    description: 'Fingerprint web frameworks, CDNs, analytics tags, and hosting history.',
    urlTemplate: 'https://builtwith.com/{domain}',
    supportedTypes: ['domain'],
  },

  // IP & MAC Address
  {
    id: 'shodan',
    name: 'Shodan Host Intelligence',
    category: 'IP & MAC Address',
    subcategory: 'Network Scanners',
    description: 'Search exposed ports, service banners, TLS certs, and vulnerabilities.',
    urlTemplate: 'https://www.shodan.io/search?query={target}',
    supportedTypes: ['ip', 'domain'],
  },
  {
    id: 'censys',
    name: 'Censys Search',
    category: 'IP & MAC Address',
    subcategory: 'Network Scanners',
    description: 'Inspect internet-wide host telemetry, autonomous systems, and TLS chains.',
    urlTemplate: 'https://search.censys.io/search?resource=hosts&q={target}',
    supportedTypes: ['ip', 'domain'],
  },
  {
    id: 'bgpview',
    name: 'BGP.he.net / Hurricane Electric',
    category: 'IP & MAC Address',
    subcategory: 'BGP & ASN Routing',
    description: 'Trace IP prefixes, ASN peering relationships, and IRR routing objects.',
    urlTemplate: 'https://bgp.he.net/ip/{ip}',
    supportedTypes: ['ip'],
  },
  {
    id: 'abuseipdb',
    name: 'AbuseIPDB',
    category: 'IP & MAC Address',
    subcategory: 'IP Reputation',
    description: 'Review community abuse reports, attack categories, and confidence score.',
    urlTemplate: 'https://www.abuseipdb.com/check/{ip}',
    supportedTypes: ['ip'],
  },
  {
    id: 'greynoise',
    name: 'GreyNoise Visualizer',
    category: 'IP & MAC Address',
    subcategory: 'Internet Noise & Scanners',
    description: 'Determine if an IP is benign internet background noise or targeted activity.',
    urlTemplate: 'https://viz.greynoise.io/ip/{ip}',
    supportedTypes: ['ip'],
  },
  {
    id: 'macvendors',
    name: 'MAC Address OUI Lookup',
    category: 'IP & MAC Address',
    subcategory: 'MAC Address',
    description: 'Identify hardware vendor from IEEE OUI MAC address prefixes.',
    urlTemplate: 'https://macvendors.com/',
    supportedTypes: ['mac', 'ip'],
  },
  {
    id: 'wigle-bssid',
    name: 'WiGLE Wi-Fi BSSID Map',
    category: 'IP & MAC Address',
    subcategory: 'MAC Address',
    description: 'Search publicly logged Wi-Fi access point BSSID / MAC locations worldwide.',
    urlTemplate: 'https://wigle.net/search?netid={target}',
    supportedTypes: ['mac'],
  },
  {
    id: 'ipinfo-io',
    name: 'IPinfo Geolocation & ASN',
    category: 'IP & MAC Address',
    subcategory: 'IP Geolocation',
    description: 'Inspect public IP city, region, ISP, ASN, and privacy/VPN classification.',
    urlTemplate: 'https://ipinfo.io/{ip}',
    supportedTypes: ['ip', 'domain', 'email'],
  },
  {
    id: 'iplocation-net',
    name: 'IPLocation.net Multi-Database Locator',
    category: 'IP & MAC Address',
    subcategory: 'IP Geolocation',
    description: 'Compare IP geolocation across MaxMind, IP2Location, DB-IP, and IPinfo side by side.',
    urlTemplate: 'https://www.iplocation.net/ip-lookup?query={ip}',
    supportedTypes: ['ip', 'domain', 'email'],
  },
  {
    id: 'whatismyipaddress',
    name: 'WhatIsMyIPAddress IP Locator',
    category: 'IP & MAC Address',
    subcategory: 'IP Geolocation',
    description: 'Check ISP assignment, connection type, and approximate IP region.',
    urlTemplate: 'https://whatismyipaddress.com/ip/{ip}',
    supportedTypes: ['ip', 'domain', 'email'],
  },
  {
    id: 'cisco-talos',
    name: 'Cisco Talos IP & Domain Reputation',
    category: 'IP & MAC Address',
    subcategory: 'IP Reputation',
    description: 'Inspect mail volume, blocklist status, network owner, and web reputation.',
    urlTemplate: 'https://talosintelligence.com/reputation_center/lookup?search={ip}',
    supportedTypes: ['ip', 'domain', 'email'],
  },
  {
    id: 'mxtoolbox-arin',
    name: 'MXToolbox ARIN & RIR IP Whois',
    category: 'IP & MAC Address',
    subcategory: 'Network Diagnostics',
    description: 'Inspect authoritative ARIN/RIR registration, PTR, and mail server blacklists.',
    urlTemplate: 'https://mxtoolbox.com/SuperTool.aspx?action=arin%3a{ip}',
    supportedTypes: ['ip', 'domain', 'email'],
  },

  // Social Networks
  {
    id: 'x-advanced',
    name: 'X (Twitter) Advanced Search',
    category: 'Social Networks',
    subcategory: 'Microblogging',
    description: 'Search historical posts, replies, and mentions for an account or keyword.',
    urlTemplate: 'https://x.com/search?q={target}&f=live',
    supportedTypes: ['username', 'domain', 'email'],
  },
  {
    id: 'reddit-search',
    name: 'Reddit User & Subreddit Index',
    category: 'Social Networks',
    subcategory: 'Communities',
    description: 'Inspect public Reddit submissions, comment cadence, and subreddits.',
    urlTemplate: 'https://www.reddit.com/user/{username}/',
    supportedTypes: ['username'],
  },
  {
    id: 'linkedin-dork',
    name: 'LinkedIn Public Google Dork',
    category: 'Social Networks',
    subcategory: 'Professional Networks',
    description: 'Discover indexed LinkedIn profiles and company affiliations via search.',
    urlTemplate: 'https://www.google.com/search?q=site%3Alinkedin.com%2Fin+{target}',
    supportedTypes: ['username', 'domain', 'email'],
  },
  {
    id: 'telegram-resolve',
    name: 'Telegram Public Handle Check',
    category: 'Social Networks',
    subcategory: 'Instant Messaging',
    description: 'Verify public Telegram channels, groups, or user handles.',
    urlTemplate: 'https://t.me/{username}',
    supportedTypes: ['username'],
  },
  {
    id: 'tiktok-osint',
    name: 'TikTok Public Profile',
    category: 'Social Networks',
    subcategory: 'Short Video',
    description: 'Review public creator profile and posted video metadata.',
    urlTemplate: 'https://www.tiktok.com/@{username}',
    supportedTypes: ['username'],
  },

  // People Search Engines
  {
    id: 'truepeoplesearch',
    name: 'TruePeopleSearch',
    category: 'People Search Engines',
    subcategory: 'US Directories',
    description: 'Public US resident directory for address, relative, and phone correlations.',
    urlTemplate: 'https://www.truepeoplesearch.com/',
    supportedTypes: ['username', 'email'],
  },
  {
    id: 'opencorporates-people',
    name: 'OpenCorporates Officers',
    category: 'People Search Engines',
    subcategory: 'Corporate Filings',
    description: 'Search company directors, officers, and registered corporate entities.',
    urlTemplate: 'https://opencorporates.com/officers?q={target}',
    supportedTypes: ['username', 'domain'],
  },
  {
    id: 'webmii',
    name: 'WebMii People Footprint',
    category: 'People Search Engines',
    subcategory: 'Web Visibility',
    description: 'Aggregate public web mentions, social links, and news citations.',
    urlTemplate: 'https://webmii.com/people?n={target}',
    supportedTypes: ['username'],
  },

  // Telephone Numbers
  {
    id: 'numlookup',
    name: 'NumLookup Carrier Check',
    category: 'Telephone Numbers',
    subcategory: 'Carrier & Line Type',
    description: 'Identify carrier, VoIP/mobile line type, and geographic region.',
    urlTemplate: 'https://www.numlookup.com/',
    supportedTypes: ['username'],
  },
  {
    id: 'sync-me',
    name: 'Sync.me Reverse Phone',
    category: 'Telephone Numbers',
    subcategory: 'Caller ID',
    description: 'Community caller-ID and spam reputation verification.',
    urlTemplate: 'https://sync.me/',
    supportedTypes: ['username'],
  },

  // Images / Videos / Docs
  {
    id: 'yandex-images',
    name: 'Yandex Reverse Image Search',
    category: 'Images / Videos / Docs',
    subcategory: 'Reverse Image',
    description: 'High-precision visual similarity, landmarks, and facial/object matching.',
    urlTemplate: 'https://yandex.com/images/',
    supportedTypes: ['url', 'domain'],
  },
  {
    id: 'tineye',
    name: 'TinEye Reverse Image',
    category: 'Images / Videos / Docs',
    subcategory: 'Reverse Image',
    description: 'Track earliest indexed appearance and modifications of an image.',
    urlTemplate: 'https://tineye.com/',
    supportedTypes: ['url', 'domain'],
  },
  {
    id: 'youtube-dataviewer',
    name: 'Bellingcat / Amnesty Video Verification',
    category: 'Images / Videos / Docs',
    subcategory: 'Video Analysis',
    description: 'Extract exact upload timestamps and keyframe thumbnails for verification.',
    urlTemplate: 'https://citizenevidence.amnestyusa.org/',
    supportedTypes: ['url'],
  },

  // Geolocation Tools / Maps
  {
    id: 'suncalc',
    name: 'SunCalc Shadow Chronolocation',
    category: 'Geolocation Tools / Maps',
    subcategory: 'Chronolocation',
    description: 'Calculate solar azimuth and shadow angles to verify photo capture times.',
    urlTemplate: 'https://www.suncalc.org/',
    supportedTypes: ['ip', 'domain'],
  },
  {
    id: 'overpass-turbo',
    name: 'Overpass Turbo (OpenStreetMap)',
    category: 'Geolocation Tools / Maps',
    subcategory: 'Spatial Queries',
    description: 'Query physical infrastructure, street features, and landmarks using OSM.',
    urlTemplate: 'https://overpass-turbo.eu/',
    supportedTypes: ['ip', 'domain'],
  },
  {
    id: 'wigle',
    name: 'WiGLE Wireless Network Map',
    category: 'Geolocation Tools / Maps',
    subcategory: 'Wireless Geolocation',
    description: 'Correlate public SSIDs and BSSIDs to physical geographic coordinates.',
    urlTemplate: 'https://wigle.net/',
    supportedTypes: ['ip', 'domain'],
    registrationRequired: true,
  },
  {
    id: 'google-maps-osint',
    name: 'Google Maps & Street View Verification',
    category: 'Geolocation Tools / Maps',
    subcategory: 'Visual Geolocation',
    description: 'Verify landmarks, street signs, and coordinates using Google Maps & Street View.',
    urlTemplate: 'https://www.google.com/maps/search/?api=1&query={target}',
    supportedTypes: ['ip', 'domain', 'username'],
  },
  {
    id: 'jimpl-exif',
    name: 'Jimpl Photo EXIF & GPS Viewer',
    category: 'Geolocation Tools / Maps',
    subcategory: 'Image Metadata',
    description: 'Inspect unstripped photo camera models, timestamps, and GPS tags safely.',
    urlTemplate: 'https://jimpl.com/',
    supportedTypes: ['url', 'domain'],
  },

  // Search Engines
  {
    id: 'google-dorks-ghdb',
    name: 'Exploit-DB Google Hacking Database',
    category: 'Search Engines',
    subcategory: 'Google Dorks',
    description: 'Curated database of advanced search operators exposing misconfigurations.',
    urlTemplate: 'https://www.exploit-db.com/google-hacking-database',
    supportedTypes: ['domain', 'url'],
  },
  {
    id: 'github-code-search',
    name: 'GitHub Code Exposure Search',
    category: 'Search Engines',
    subcategory: 'Code Search',
    description: 'Search public source repositories for leaked references to the target.',
    urlTemplate: 'https://github.com/search?q=%22{target}%22&type=code',
    supportedTypes: ['domain', 'email', 'username', 'ip'],
    registrationRequired: true,
  },
  {
    id: 'grep-app',
    name: 'grep.app Public Code Search',
    category: 'Search Engines',
    subcategory: 'Code Search',
    description: 'Search across half a million public Git repos instantly without login.',
    urlTemplate: 'https://grep.app/search?q={target}',
    supportedTypes: ['domain', 'email', 'username', 'ip'],
  },

  // Archives
  {
    id: 'wayback-machine',
    name: 'Internet Archive Wayback Machine',
    category: 'Archives',
    subcategory: 'Web Archives',
    description: 'Inspect historical snapshots of websites, deleted pages, and JS files.',
    urlTemplate: 'https://web.archive.org/web/*/{target}',
    supportedTypes: ['domain', 'url'],
  },
  {
    id: 'archive-today',
    name: 'archive.today',
    category: 'Archives',
    subcategory: 'Web Archives',
    description: 'Search or capture immutable point-in-time web page snapshots.',
    urlTemplate: 'https://archive.today/{target}',
    supportedTypes: ['domain', 'url'],
  },

  // Public & Business Records
  {
    id: 'sec-edgar',
    name: 'SEC EDGAR Filings',
    category: 'Public & Business Records',
    subcategory: 'Financial Filings',
    description: 'Search US public company 10-K, 8-K, and beneficial ownership filings.',
    urlTemplate: 'https://www.sec.gov/edgar/search/#/q={target}',
    supportedTypes: ['domain', 'username'],
  },
  {
    id: 'opencorporates',
    name: 'OpenCorporates Registry',
    category: 'Public & Business Records',
    subcategory: 'Global Entities',
    description: 'Search legal corporate registrations across 140+ jurisdictions.',
    urlTemplate: 'https://opencorporates.com/companies?q={target}',
    supportedTypes: ['domain', 'username'],
  },
  {
    id: 'aleph-occrp',
    name: 'OCCRP Aleph Investigative Data',
    category: 'Public & Business Records',
    subcategory: 'Leaks & Registries',
    description: 'Cross-reference corporate registries, sanctions, and public procurement.',
    urlTemplate: 'https://aleph.occrp.org/search?q={target}',
    supportedTypes: ['domain', 'email', 'username'],
  },

  // Transportation
  {
    id: 'adsb-exchange',
    name: 'ADS-B Exchange Flight Tracking',
    category: 'Transportation',
    subcategory: 'Air Traffic',
    description: 'Unfiltered global aircraft transponder tracking by ICAO hex or tail number.',
    urlTemplate: 'https://globe.adsbexchange.com/',
    supportedTypes: ['username'],
  },
  {
    id: 'marinetraffic',
    name: 'MarineTraffic AIS',
    category: 'Transportation',
    subcategory: 'Maritime',
    description: 'Track global vessel movements by IMO, MMSI, or vessel name.',
    urlTemplate: 'https://www.marinetraffic.com/',
    supportedTypes: ['username'],
  },

  // Digital Currency
  {
    id: 'blockchain-explorer',
    name: 'Blockchain.com Explorer',
    category: 'Digital Currency',
    subcategory: 'Bitcoin & Crypto',
    description: 'Trace BTC/ETH addresses, transaction hashes, and UTXO flows.',
    urlTemplate: 'https://www.blockchain.com/explorer/search?search={target}',
    supportedTypes: ['hash', 'username'],
  },
  {
    id: 'etherscan',
    name: 'Etherscan',
    category: 'Digital Currency',
    subcategory: 'Ethereum',
    description: 'Inspect smart contracts, ERC-20 transfers, and ENS ownership.',
    urlTemplate: 'https://etherscan.io/search?q={target}',
    supportedTypes: ['hash', 'username', 'domain'],
  },

  // Threat Intelligence
  {
    id: 'virustotal',
    name: 'VirusTotal Intelligence',
    category: 'Threat Intelligence',
    subcategory: 'Multi-Indicator',
    description: 'Analyze file hashes, domains, IPs, and URLs across 70+ security engines.',
    urlTemplate: 'https://www.virustotal.com/gui/search/{target}',
    supportedTypes: ['hash', 'domain', 'ip', 'url'],
  },
  {
    id: 'alienvault-otx',
    name: 'AlienVault OTX',
    category: 'Threat Intelligence',
    subcategory: 'Threat Pulses',
    description: 'Search community threat pulses, IOCs, and passive DNS.',
    urlTemplate: 'https://otx.alienvault.com/browse/global/pulses?q={target}',
    supportedTypes: ['hash', 'domain', 'ip', 'url'],
  },
  {
    id: 'threatfox',
    name: 'abuse.ch ThreatFox',
    category: 'Threat Intelligence',
    subcategory: 'IOC Sharing',
    description: 'Query malware C2 IPs, domains, and payload hashes.',
    urlTemplate: 'https://threatfox.abuse.ch/browse.php?search=ioc%3A{target}',
    supportedTypes: ['hash', 'domain', 'ip'],
  },

  // Malicious File Analysis
  {
    id: 'malwarebazaar',
    name: 'MalwareBazaar',
    category: 'Malicious File Analysis',
    subcategory: 'Sample Repository',
    description: 'Look up file hashes, YARA signatures, and malware family tags.',
    urlTemplate: 'https://bazaar.abuse.ch/browse.php?search={hash}',
    supportedTypes: ['hash'],
  },
  {
    id: 'hybrid-analysis',
    name: 'Hybrid Analysis Sandbox',
    category: 'Malicious File Analysis',
    subcategory: 'Dynamic Sandboxing',
    description: 'Inspect behavioral process trees, mutexes, and network IOCs.',
    urlTemplate: 'https://www.hybrid-analysis.com/search?query={hash}',
    supportedTypes: ['hash', 'domain', 'ip'],
  },

  // Exploits & Advisories
  {
    id: 'nvd-nist',
    name: 'NIST National Vulnerability Database',
    category: 'Exploits & Advisories',
    subcategory: 'CVE Repository',
    description: 'Search authoritative CVE advisories, CVSS scoring, and CPE products.',
    urlTemplate: 'https://nvd.nist.gov/vuln/search/results?query={target}',
    supportedTypes: ['domain', 'username'],
  },
  {
    id: 'cisa-kev',
    name: 'CISA Known Exploited Vulnerabilities',
    category: 'Exploits & Advisories',
    subcategory: 'Active Exploitation',
    description: 'Check catalog of vulnerabilities actively exploited in the wild.',
    urlTemplate: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    supportedTypes: ['domain', 'username'],
  },

  // Dark Web
  {
    id: 'ahmia',
    name: 'Ahmia Onion Search',
    category: 'Dark Web',
    subcategory: 'Tor Search',
    description: 'Clearnet index of public Tor hidden services (filtered for safety).',
    urlTemplate: 'https://ahmia.fi/search/?q={target}',
    supportedTypes: ['domain', 'email', 'username'],
  },
  {
    id: 'ransomwatch',
    name: 'Ransomware.live Tracker',
    category: 'Dark Web',
    subcategory: 'Extortion Monitoring',
    description: 'Monitor public extortion leak claims by organization or domain.',
    urlTemplate: 'https://www.ransomware.live/?search={target}',
    supportedTypes: ['domain', 'username'],
  },

  // Metadata & Encoding
  {
    id: 'cyberchef',
    name: 'GCHQ CyberChef',
    category: 'Metadata & Encoding',
    subcategory: 'Encoding / Decoding',
    description: 'The cyber Swiss Army knife for decoding, regex, and binary parsing.',
    urlTemplate: 'https://gchq.github.io/CyberChef/',
    supportedTypes: ['hash', 'domain', 'ip', 'email', 'username', 'url'],
  },
  {
    id: 'exiftool-ref',
    name: 'ExifTool Specification',
    category: 'Metadata & Encoding',
    subcategory: 'Document & Image Metadata',
    description: 'Industry-standard reference for image, PDF, and media metadata tags.',
    urlTemplate: 'https://exiftool.org/TagNames/index.html',
    supportedTypes: ['url', 'domain'],
  },

  // OPSEC & Documentation
  {
    id: 'bellingcat-toolkit',
    name: 'Bellingcat Online Investigation Toolkit',
    category: 'OPSEC & Documentation',
    subcategory: 'Methodology & Guides',
    description: 'Curated open-source verification methodologies and satellite resources.',
    urlTemplate: 'https://bellingcat.gitbook.io/toolkit',
    supportedTypes: ['domain', 'ip', 'email', 'username', 'hash', 'url'],
  },
  {
    id: 'osint-framework-orig',
    name: 'OSINT Framework Reference',
    category: 'OPSEC & Documentation',
    subcategory: 'Taxonomy',
    description: 'Original OSINT Framework tree maintained by Justin Nordine.',
    urlTemplate: 'https://osintframework.com/',
    supportedTypes: ['domain', 'ip', 'email', 'username', 'hash', 'url'],
  },
];

export function interpolateToolUrl(
  tool: FrameworkTool,
  target: string,
  detectedType: TargetType,
  resolvedIp?: string
): string {
  const cleanTarget = target.trim();
  let domain = cleanTarget;
  if (detectedType === 'email' && cleanTarget.includes('@')) {
    domain = cleanTarget.split('@')[1];
  } else if (detectedType === 'url') {
    try {
      domain = new URL(cleanTarget).hostname;
    } catch {
      domain = cleanTarget;
    }
  }
  const username =
    detectedType === 'email' && cleanTarget.includes('@')
      ? cleanTarget.split('@')[0]
      : cleanTarget.replace(/^@/, '');
  const ipValue =
    resolvedIp && resolvedIp.trim()
      ? resolvedIp.trim()
      : detectedType === 'ip'
        ? cleanTarget
        : domain;

  const encodedTarget = encodeURIComponent(cleanTarget);
  const encodedDomain = encodeURIComponent(domain);
  const encodedUsername = encodeURIComponent(username);
  const encodedIp = encodeURIComponent(ipValue);

  return tool.urlTemplate
    .replaceAll('{target}', encodedTarget)
    .replaceAll('{domain}', encodedDomain)
    .replaceAll('{ip}', encodedIp)
    .replaceAll('{email}', encodedTarget)
    .replaceAll('{username}', encodedUsername)
    .replaceAll('{hash}', encodedTarget);
}

export function detectTargetTypeClient(raw: string): TargetType {
  const trimmed = raw.trim();
  if (!trimmed) return 'domain';
  if (/^https?:\/\//i.test(trimmed)) return 'url';
  if (
    /^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/.test(trimmed) ||
    /^([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}$/.test(trimmed) ||
    /^[0-9A-Fa-f]{12}$/.test(trimmed)
  ) {
    return 'mac';
  }
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(trimmed) || (trimmed.includes(':') && !trimmed.includes(' '))) {
    return 'ip';
  }
  if (/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(trimmed)) return 'email';
  if (/^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$|^[a-fA-F0-9]{128}$|^\$2[aby]\$/.test(trimmed)) {
    return 'hash';
  }
  if (/^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}$/.test(trimmed)) return 'domain';
  return 'username';
}

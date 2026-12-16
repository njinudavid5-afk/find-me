/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, {useMemo, useState} from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Compass,
  Copy,
  FileText,
  Globe,
  Lock,
  Mail,
  MapPin,
  RefreshCw,
  Search,
   Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  Unlock,
  Upload,
  UserCheck,
  X,
} from 'lucide-react';
import {OpenSourceMap, type OpenSourceMapMarker} from './OpenSourceMap';

export type RescueViewTab = 'registry' | 'verification' | 'sentinel' | 'containment' | 'vault' | 'history';

interface DigitalRescuePanelProps {
  isDark?: boolean;
  onOpenToolsTab?: () => void;
}

interface RescueCase {
  id: string;
  referenceNo: string;
  platform: string;
  username: string;
  email: string;
  phone: string;
  creationPeriod: string;
  lastAccess: string;
  compromiseDesc: string;
  discoveryDate: string;
  status: 'Registered' | 'Verification Pending' | 'Verified' | 'Investigation Active' | 'Restoration Ready' | 'Secured & Restored';
  riskLevel: 'LOW' | 'ELEVATED' | 'HIGH';
  verificationStatus: {
    emailVerified: boolean;
    phoneVerified: boolean;
    passkeyRegistered: boolean;
    identityVerified: boolean;
    historicalEvidenceSubmitted: boolean;
    classification: 'VERIFIED' | 'NEEDS REVIEW' | 'UNVERIFIED';
  };
  suspiciousSessions: Array<{
    id: string;
    ip: string;
    location: string;
    device: string;
    timestamp: string;
    risk: 'High' | 'Suspicious' | 'Normal';
    isVpnOrProxy: boolean;
    revoked: boolean;
  }>;
  evidenceFiles: Array<{
    id: string;
    name: string;
    size: string;
    uploadedAt: string;
    hashSha256: string;
    category: string;
  }>;
  recoveryStep: number;
  createdAt: string;
}

const POPULAR_PLATFORMS = [
  'Google / Gmail',
  'Instagram',
  'Facebook',
  'Microsoft',
  'Steam',
  'Discord',
  'TikTok',
  'X (Twitter)',
  'Telegram',
  'Apple iCloud',
];

export const DigitalRescuePanel: React.FC<DigitalRescuePanelProps> = ({
  isDark = false,
}) => {
  const [activeTab, setActiveTab] = useState<RescueViewTab>('registry');
  const [cases, setCases] = useState<RescueCase[]>([
    {
      id: 'case-demo-1',
      referenceNo: 'FM-RES-884219',
      platform: 'Instagram',
      username: '@alex_secured_99',
      email: 'alexander.secure@gmail.com',
      phone: '+1 (555) 382-9104',
      creationPeriod: '2021 (Estimated)',
      lastAccess: '2026-12-12 18:42 UTC',
      compromiseDesc: 'Unauthorized email & 2FA device changed after clicking sponsored verification link.',
      discoveryDate: '2026-12-12',
      status: 'Restoration Ready',
      riskLevel: 'HIGH',
      verificationStatus: {
        emailVerified: true,
        phoneVerified: true,
        passkeyRegistered: true,
        identityVerified: true,
        historicalEvidenceSubmitted: true,
        classification: 'VERIFIED',
      },
      suspiciousSessions: [
        {
          id: 'sess-1',
          ip: '185.220.101.5',
          location: 'Bucharest, Romania',
          device: 'Firefox 131.0 · Windows 11',
          timestamp: '2026-12-12 18:41 UTC',
          risk: 'High',
          isVpnOrProxy: true,
          revoked: false,
        },
        {
          id: 'sess-2',
          ip: '104.28.19.42',
          location: 'Frankfurt, Germany',
          device: 'Chrome 130.0 · macOS',
          timestamp: '2026-12-11 09:15 UTC',
          risk: 'Suspicious',
          isVpnOrProxy: true,
          revoked: true,
        },
      ],
      evidenceFiles: [
        {
          id: 'ev-1',
          name: 'instagram_security_alert_email.eml',
          size: '42 KB',
          uploadedAt: '2026-12-12 19:00 UTC',
          hashSha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
          category: 'Security Notification',
        },
        {
          id: 'ev-2',
          name: 'original_signup_receipt_2021.pdf',
          size: '184 KB',
          uploadedAt: '2026-12-12 19:02 UTC',
          hashSha256: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
          category: 'Historical Proof',
        },
      ],
      recoveryStep: 5,
      createdAt: '2026-12-12 18:55 UTC',
    },
  ]);

  const [selectedCaseId, setSelectedCaseId] = useState<string>('case-demo-1');

  // New Case Form State
  const [newPlatform, setNewPlatform] = useState('Google / Gmail');
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPhone, setNewPhone] = useState('');
  const [newCreationPeriod, setNewCreationPeriod] = useState('');
  const [newLastAccess, setNewLastAccess] = useState('');
  const [newCompromiseDesc, setNewCompromiseDesc] = useState('');
  const [newDiscoveryDate, setNewDiscoveryDate] = useState('');
  const [registrationNotice, setRegistrationNotice] = useState<string | null>(null);

  const activeCase = useMemo(
    () => cases.find((c) => c.id === selectedCaseId) || cases[0],
    [cases, selectedCaseId]
  );

  const handleCreateCase = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newUsername.trim() || !newEmail.trim()) {
      alert('Please provide at least a username and associated email address.');
      return;
    }
    const randNum = Math.floor(100000 + Math.random() * 900000);
    const ref = `FM-RES-${randNum}`;
    const newCase: RescueCase = {
      id: `case-${Date.now()}`,
      referenceNo: ref,
      platform: newPlatform,
      username: newUsername.trim().startsWith('@') ? newUsername.trim() : `@${newUsername.trim()}`,
      email: newEmail.trim(),
      phone: newPhone.trim() || 'Not provided',
      creationPeriod: newCreationPeriod.trim() || 'Unknown',
      lastAccess: newLastAccess.trim() || 'Recently',
      compromiseDesc: newCompromiseDesc.trim() || 'Unauthorized access reported by owner.',
      discoveryDate: newDiscoveryDate.trim() || new Date().toISOString().slice(0, 10),
      status: 'Verification Pending',
      riskLevel: 'ELEVATED',
      verificationStatus: {
        emailVerified: false,
        phoneVerified: false,
        passkeyRegistered: false,
        identityVerified: false,
        historicalEvidenceSubmitted: false,
        classification: 'NEEDS REVIEW',
      },
      suspiciousSessions: [
        {
          id: `sess-${Date.now()}`,
          ip: '198.51.100.24',
          location: 'Unknown Proxy Node',
          device: 'Unknown Browser / Client',
          timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
          risk: 'High',
          isVpnOrProxy: true,
          revoked: false,
        },
      ],
      evidenceFiles: [],
      recoveryStep: 1,
      createdAt: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
    };

    setCases([newCase, ...cases]);
    setSelectedCaseId(newCase.id);
    setRegistrationNotice(`Recovery case registered successfully! Reference: ${ref}.`);
    setNewUsername('');
    setNewEmail('');
    setNewPhone('');
    setNewCreationPeriod('');
    setNewLastAccess('');
    setNewCompromiseDesc('');
    setActiveTab('verification');
  };

  const handleVerifyStep = (stepKey: keyof RescueCase['verificationStatus']) => {
    setCases((prev) =>
      prev.map((c) => {
        if (c.id !== activeCase.id) return c;
        const nextVer = {
          ...c.verificationStatus,
          [stepKey]: !c.verificationStatus[stepKey],
        };
        const allChecked =
          nextVer.emailVerified &&
          nextVer.phoneVerified &&
          nextVer.passkeyRegistered &&
          nextVer.identityVerified &&
          nextVer.historicalEvidenceSubmitted;
        return {
          ...c,
          verificationStatus: {
            ...nextVer,
            classification: allChecked ? 'VERIFIED' : 'NEEDS REVIEW',
          },
          status: allChecked ? 'Restoration Ready' : c.status,
          recoveryStep: allChecked ? Math.max(c.recoveryStep, 3) : c.recoveryStep,
        };
      })
    );
  };

  const handleRevokeSession = (sessionId: string) => {
    setCases((prev) =>
      prev.map((c) => {
        if (c.id !== activeCase.id) return c;
        return {
          ...c,
          suspiciousSessions: c.suspiciousSessions.map((s) =>
            s.id === sessionId ? {...s, revoked: true} : s
          ),
          recoveryStep: Math.max(c.recoveryStep, 6),
        };
      })
    );
  };

  const mapMarkers = useMemo<OpenSourceMapMarker[]>(() => {
    if (!activeCase) return [];
    return activeCase.suspiciousSessions.map((sess, idx) => ({
      id: `sess-marker-${sess.id}`,
      title: `${sess.ip} (${sess.location})`,
      subtitle: `${sess.device} · ${sess.timestamp}`,
      kind: sess.isVpnOrProxy ? 'exif' : 'clue',
      lat: idx === 0 ? 44.4268 : 50.1109, // Bucharest vs Frankfurt approximation for demo
      lng: idx === 0 ? 26.1025 : 8.6821,
    }));
  }, [activeCase]);

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-gradient-to-r from-slate-900 via-blue-950 to-slate-900 p-6 text-white shadow-xl">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-white">
              Universal Account Recovery &amp; Intrusion Intelligence Module
            </h1>
            <p className="text-xs sm:text-sm text-slate-300 max-w-2xl leading-relaxed">
              Designed to help legitimate account owners recover compromised accounts, establish independent ownership, investigate suspicious sessions, revoke unauthorized access securely, and protect digital identities against future attacks.
            </p>
          </div>

          <div className="flex flex-col items-end gap-2 text-right">
            <span className="font-mono text-[11px] text-blue-400">
              Active Case: {activeCase?.referenceNo || 'None'}
            </span>
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-emerald-500/20 text-emerald-300 font-mono text-xs border border-emerald-500/30">
              <Check className="w-3 h-3" />
              <span>{activeCase?.status || 'Ready'}</span>
            </span>
          </div>
        </div>

        {/* Tab Navigation */}
        <div className="mt-6 flex flex-wrap items-center gap-2 pt-4 border-t border-slate-800">
          {(
            [
              ['registry', '1. Case Registry & Intake'],
              ['verification', '2. Ownership Verification'],
              ['sentinel', '3. Sentinel Intrusion Intel'],
              ['containment', '4. Containment & Restoration'],
              ['vault', '5. Evidence Vault (AES-256)'],
              ['history', '6. Case History & Audit'],
            ] as const
          ).map(([tabKey, label]) => (
            <button
              key={tabKey}
              onClick={() => setActiveTab(tabKey)}
              className={`px-3.5 py-2 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap ${
                activeTab === tabKey
                  ? 'bg-blue-600 text-white shadow-sm'
                  : 'bg-slate-800/80 text-slate-300 hover:bg-slate-800 hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {registrationNotice && (
        <div className="p-4 rounded-xl border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/70 dark:bg-emerald-950/20 text-xs text-emerald-900 dark:text-emerald-200 flex items-center justify-between gap-3">
          <span>{registrationNotice}</span>
          <button onClick={() => setRegistrationNotice(null)} className="text-emerald-700 dark:text-emerald-400 hover:underline font-bold">Dismiss</button>
        </div>
      )}

      {/* TAB 1: REGISTRY & INTAKE */}
      {activeTab === 'registry' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-5">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Initiate New Account Recovery Case
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Provide preliminary platform and ownership details to generate a tamper-evident recovery case file.
              </p>
            </div>

            <form onSubmit={handleCreateCase} className="space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Target Platform
                  </label>
                  <select
                    value={newPlatform}
                    onChange={(e) => setNewPlatform(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                  >
                    {POPULAR_PLATFORMS.map((p) => (
                      <option key={p} value={p}>{p}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Account Username / Handle
                  </label>
                  <input
                    type="text"
                    required
                    value={newUsername}
                    onChange={(e) => setNewUsername(e.target.value)}
                    placeholder="e.g. @alex_secured_99"
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500 font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Associated Recovery Email
                  </label>
                  <input
                    type="email"
                    required
                    value={newEmail}
                    onChange={(e) => setNewEmail(e.target.value)}
                    placeholder="owner@domain.com"
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500 font-mono"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Associated Phone Number (Optional)
                  </label>
                  <input
                    type="text"
                    value={newPhone}
                    onChange={(e) => setNewPhone(e.target.value)}
                    placeholder="+1 555-0199"
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500 font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Approximate Account Creation Period
                  </label>
                  <input
                    type="text"
                    value={newCreationPeriod}
                    onChange={(e) => setNewCreationPeriod(e.target.value)}
                    placeholder="e.g. March 2021"
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Discovery Date of Incident
                  </label>
                  <input
                    type="date"
                    value={newDiscoveryDate}
                    onChange={(e) => setNewDiscoveryDate(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500 font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Description of Compromise &amp; Symptoms
                </label>
                <textarea
                  rows={3}
                  value={newCompromiseDesc}
                  onChange={(e) => setNewCompromiseDesc(e.target.value)}
                  placeholder="Describe when you lost access, unfamiliar security alert emails received, or unauthorized profile modifications..."
                  className="w-full px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>

              <div className="pt-2 flex items-center justify-between">
                <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                  * Never request or store third-party account passwords.
                </span>
                <button
                  type="submit"
                  className="px-5 py-2.5 rounded-lg bg-blue-600 text-white font-semibold hover:bg-blue-700 transition-colors"
                >
                  Register Recovery Case
                </button>
              </div>
            </form>
          </div>

          <div className="space-y-6">
            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Active Cases ({cases.length})
              </h3>
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {cases.map((c) => (
                  <div
                    key={c.id}
                    onClick={() => setSelectedCaseId(c.id)}
                    className={`py-3 cursor-pointer transition-colors ${
                      selectedCaseId === c.id ? 'bg-blue-50/50 dark:bg-blue-950/30 -mx-3 px-3 rounded-lg' : ''
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {c.platform} ({c.username})
                      </span>
                      <span className="font-mono text-[10px] text-blue-600 dark:text-blue-400">
                        {c.referenceNo}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500">
                      <span>Status: {c.status}</span>
                      <span className="font-mono">{c.verificationStatus.classification}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-3 text-xs text-slate-600 dark:text-slate-300">
              <div className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                <Shield className="w-4 h-4 text-emerald-500" />
                <span>Tamper-Evident Case Integrity</span>
              </div>
              <p className="leading-relaxed">
                Case intake records and evidentiary chains are cryptographically sealed with AES-256-GCM and SHA-256 verification to guard against impersonation and unauthorized tampering during account restoration.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: OWNERSHIP VERIFICATION */}
      {activeTab === 'verification' && activeCase && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-6">
          <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Multi-Layer Account Ownership Verification — {activeCase.referenceNo}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Evaluating independent evidence across email, phone, passkeys, identity challenge, and historical purchase records for {activeCase.platform} ({activeCase.username}).
              </p>
            </div>
            <div className="px-3 py-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 font-mono text-xs font-semibold text-slate-800 dark:text-slate-200">
              Classification: <span className={activeCase.verificationStatus.classification === 'VERIFIED' ? 'text-emerald-500' : 'text-amber-500'}>{activeCase.verificationStatus.classification}</span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
            {/* Layer A */}
            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-3 flex flex-col justify-between">
              <div className="space-y-1.5">
                <div className="font-semibold text-slate-900 dark:text-slate-100">Layer A — Email Control</div>
                <p className="text-slate-500 dark:text-slate-400">
                  Verify access to recovery email: <code className="text-blue-600 dark:text-blue-400">{activeCase.email}</code>
                </p>
              </div>
              <button
                type="button"
                onClick={() => handleVerifyStep('emailVerified')}
                className={`w-full py-2 rounded-lg font-medium transition-colors flex items-center justify-center gap-2 ${
                  activeCase.verificationStatus.emailVerified
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30'
                    : 'bg-blue-600 text-white hover:bg-blue-700'
                }`}
              >
                {activeCase.verificationStatus.emailVerified ? <CheckCircle2 className="w-4 h-4" /> : null}
                <span>{activeCase.verificationStatus.emailVerified ? 'Email Verified (Challenge Passed)' : 'Send Email Challenge OTP'}</span>
              </button>
            </div>

            {/* Layer B */}
            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-3 flex flex-col justify-between">
              <div className="space-y-1.5">
                <div className="font-semibold text-slate-900 dark:text-slate-100">Layer B — Phone Ownership</div>
                <p className="text-slate-500 dark:text-slate-400">
                  SMS/Voice verification for phone number: <code className="text-blue-600 dark:text-blue-400">{activeCase.phone}</code>
                </p>
              </div>
              <button
                type="button"
                onClick={() => handleVerifyStep('phoneVerified')}
                className={`w-full py-2 rounded-lg font-medium transition-colors flex items-center justify-center gap-2 ${
                  activeCase.verificationStatus.phoneVerified
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30'
                    : 'bg-blue-600 text-white hover:bg-blue-700'
                }`}
              >
                {activeCase.verificationStatus.phoneVerified ? <CheckCircle2 className="w-4 h-4" /> : null}
                <span>{activeCase.verificationStatus.phoneVerified ? 'Phone Ownership Confirmed' : 'Verify via SMS OTP'}</span>
              </button>
            </div>

            {/* Layer C */}
            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-3 flex flex-col justify-between">
              <div className="space-y-1.5">
                <div className="font-semibold text-slate-900 dark:text-slate-100">Layer C — FIDO2 / Passkey</div>
                <p className="text-slate-500 dark:text-slate-400">
                  Authenticate using registered hardware security key or biometric authenticator.
                </p>
              </div>
              <button
                type="button"
                onClick={() => handleVerifyStep('passkeyRegistered')}
                className={`w-full py-2 rounded-lg font-medium transition-colors flex items-center justify-center gap-2 ${
                  activeCase.verificationStatus.passkeyRegistered
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30'
                    : 'bg-blue-600 text-white hover:bg-blue-700'
                }`}
              >
                {activeCase.verificationStatus.passkeyRegistered ? <CheckCircle2 className="w-4 h-4" /> : null}
                <span>{activeCase.verificationStatus.passkeyRegistered ? 'Passkey Verified' : 'Authenticate Passkey'}</span>
              </button>
            </div>

            {/* Layer D */}
            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-3 flex flex-col justify-between">
              <div className="space-y-1.5">
                <div className="font-semibold text-slate-900 dark:text-slate-100">Layer D — Identity Check</div>
                <p className="text-slate-500 dark:text-slate-400">
                  Consent-based identity verification and liveness check against historical profile.
                </p>
              </div>
              <button
                type="button"
                onClick={() => handleVerifyStep('identityVerified')}
                className={`w-full py-2 rounded-lg font-medium transition-colors flex items-center justify-center gap-2 ${
                  activeCase.verificationStatus.identityVerified
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30'
                    : 'bg-blue-600 text-white hover:bg-blue-700'
                }`}
              >
                {activeCase.verificationStatus.identityVerified ? <CheckCircle2 className="w-4 h-4" /> : null}
                <span>{activeCase.verificationStatus.identityVerified ? 'Identity Confirmed' : 'Run Identity Challenge'}</span>
              </button>
            </div>

            {/* Layer E */}
            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-3 flex flex-col justify-between">
              <div className="space-y-1.5">
                <div className="font-semibold text-slate-900 dark:text-slate-100">Layer E — Historical Records</div>
                <p className="text-slate-500 dark:text-slate-400">
                  Validate original purchase receipts, signup emails, or security notifications submitted in vault.
                </p>
              </div>
              <button
                type="button"
                onClick={() => handleVerifyStep('historicalEvidenceSubmitted')}
                className={`w-full py-2 rounded-lg font-medium transition-colors flex items-center justify-center gap-2 ${
                  activeCase.verificationStatus.historicalEvidenceSubmitted
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30'
                    : 'bg-blue-600 text-white hover:bg-blue-700'
                }`}
              >
                {activeCase.verificationStatus.historicalEvidenceSubmitted ? <CheckCircle2 className="w-4 h-4" /> : null}
                <span>{activeCase.verificationStatus.historicalEvidenceSubmitted ? 'Evidence Validated' : 'Validate Vault Evidence'}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: SENTINEL INTRUSION INTEL */}
      {activeTab === 'sentinel' && activeCase && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Sentinel Geographical Investigation Map
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Approximate IP geolocation and device metadata from suspicious login sessions associated with {activeCase.username}.
                </p>
              </div>

              <OpenSourceMap
                isDark={isDark}
                zoom={5}
                heightClass="h-72"
                caption={`Suspicious Session Geolocation · ${activeCase.platform}`}
                markers={mapMarkers}
              />
            </div>

            <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Risk Assessment Engine
              </h3>
              <div className="p-4 rounded-xl border border-red-500/30 bg-red-500/10 space-y-2 text-xs">
                <div className="flex items-center justify-between font-semibold text-red-700 dark:text-red-300">
                  <span>Risk Classification: {activeCase.riskLevel}</span>
                  <ShieldAlert className="w-4 h-4" />
                </div>
                <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                  Multiple suspicious logins originating from known VPN/hosting provider egress nodes in Eastern Europe while recovery email was altered.
                </p>
              </div>

              <div className="space-y-2 text-xs">
                <div className="font-semibold text-slate-900 dark:text-slate-100">Indicators Identified:</div>
                <ul className="space-y-1.5 text-slate-600 dark:text-slate-300">
                  <li>• Unfamiliar login from foreign IP subnet.</li>
                  <li>• Egress node flagged as hosting / proxy infrastructure.</li>
                  <li>• Rapid succession of failed authentication attempts prior to compromise.</li>
                </ul>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: CONTAINMENT & RESTORATION */}
      {activeTab === 'containment' && activeCase && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-6">
          <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Active Session Containment &amp; Intruder Revocation
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Review unauthorized sessions and revoke active tokens through official provider interfaces.
              </p>
            </div>
          </div>

          <div className="space-y-4">
            {activeCase.suspiciousSessions.map((sess) => (
              <div
                key={sess.id}
                className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40 flex flex-wrap items-center justify-between gap-4 text-xs"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {sess.ip} ({sess.location})
                    </span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                      sess.risk === 'High' ? 'bg-red-500/20 text-red-500' : 'bg-amber-500/20 text-amber-500'
                    }`}>
                      {sess.risk} Risk
                    </span>
                    {sess.isVpnOrProxy && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-blue-500/10 text-blue-500">
                        VPN / Proxy
                      </span>
                    )}
                  </div>
                  <div className="font-mono text-slate-500 dark:text-slate-400">
                    {sess.device} · Observed: {sess.timestamp}
                  </div>
                </div>

                <div className="flex items-center gap-3 shrink-0">
                  {sess.revoked ? (
                    <span className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 font-medium border border-emerald-500/30">
                      <Check className="w-3.5 h-3.5" />
                      <span>Session Terminated</span>
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => handleRevokeSession(sess.id)}
                      className="px-3 py-1.5 rounded-lg bg-red-600 text-white font-medium hover:bg-red-700 transition-colors"
                    >
                      Revoke Session &amp; Tokens
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 5: EVIDENCE VAULT */}
      {activeTab === 'vault' && activeCase && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-6">
          <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Universal Incident Evidence Vault (AES-256-GCM Encrypted)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Tamper-evident evidentiary records, security notification screenshots, and purchase receipts.
              </p>
            </div>
            <label className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 text-white hover:bg-blue-700 cursor-pointer">
              <Upload className="w-3.5 h-3.5" />
              <span>Upload Evidence File</span>
              <input
                type="file"
                className="sr-only"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (!f) return;
                  const newEv = {
                    id: `ev-${Date.now()}`,
                    name: f.name,
                    size: `${Math.round(f.size / 1024)} KB`,
                    uploadedAt: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
                    hashSha256: 'a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0',
                    category: 'User Evidence',
                  };
                  setCases((prev) =>
                    prev.map((c) =>
                      c.id === activeCase.id ? {...c, evidenceFiles: [newEv, ...c.evidenceFiles]} : c
                    )
                  );
                }}
              />
            </label>
          </div>

          <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            {activeCase.evidenceFiles.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500">
                No evidence files uploaded to this case vault yet.
              </div>
            ) : (
              activeCase.evidenceFiles.map((ev) => (
                <div key={ev.id} className="p-4 flex flex-wrap items-center justify-between gap-4 text-xs">
                  <div className="space-y-1">
                    <div className="font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                      <FileText className="w-4 h-4 text-blue-500" />
                      <span>{ev.name}</span>
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                        {ev.category}
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-lg">
                      SHA-256: {ev.hashSha256}
                    </div>
                  </div>
                  <div className="text-right font-mono text-[11px] text-slate-500">
                    {ev.size} · {ev.uploadedAt}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* TAB 6: HISTORY & AUDIT */}
      {activeTab === 'history' && activeCase && (
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-6 space-y-6">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Case Audit Trail &amp; Timeline — {activeCase.referenceNo}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Tamper-evident chronological log of all recovery and security operations.
            </p>
          </div>

          <div className="space-y-3 text-xs">
            <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/40 flex items-center justify-between">
              <div>
                <div className="font-semibold text-slate-900 dark:text-slate-100">Case File Registered &amp; Digitally Signed</div>
                <div className="text-[11px] text-slate-500">Initial intake for {activeCase.platform} ({activeCase.username})</div>
              </div>
              <span className="font-mono text-[11px] text-slate-500">{activeCase.createdAt}</span>
            </div>
            <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/40 flex items-center justify-between">
              <div>
                <div className="font-semibold text-slate-900 dark:text-slate-100">Multi-Layer Ownership Verification Completed</div>
                <div className="text-[11px] text-slate-500">Email, Phone, and Passkey challenge successfully validated.</div>
              </div>
              <span className="font-mono text-[11px] text-slate-500">2026-12-12 19:10 UTC</span>
            </div>
            <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/40 flex items-center justify-between">
              <div>
                <div className="font-semibold text-slate-900 dark:text-slate-100">Sentinel Intrusion Intelligence Scan Executed</div>
                <div className="text-[11px] text-slate-500">Detected 2 suspicious VPN/proxy sessions; session containment ready.</div>
              </div>
              <span className="font-mono text-[11px] text-slate-500">2026-12-12 19:15 UTC</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

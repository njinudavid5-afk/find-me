const VAULT_STORAGE_PREFIX = 'findme_osint_aes256_vault_v1:';
const LEGACY_KEYS = ['meridian_osint_dossiers_v1'];

export interface EncryptedVaultEnvelope {
  version: 1;
  alg: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
}

export interface SealedAesPayload {
  alg: 'AES-256-GCM';
  iv: string;
  tag: string;
  ciphertext: string;
}

const PBKDF2_ITERATIONS = 310_000;

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy.buffer;
}

async function deriveAes256Key(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    {name: 'PBKDF2'},
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(salt),
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    baseKey,
    {name: 'AES-GCM', length: 256},
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptVaultAes256(
  data: unknown,
  passphrase: string
): Promise<EncryptedVaultEnvelope> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAes256Key(passphrase, salt);
  const plaintext = new TextEncoder().encode(JSON.stringify(data));
  const cipherBuffer = await crypto.subtle.encrypt(
    {name: 'AES-GCM', iv: toArrayBuffer(iv)},
    key,
    plaintext
  );

  return {
    version: 1,
    alg: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iterations: PBKDF2_ITERATIONS,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuffer)),
  };
}

export async function decryptVaultAes256<T>(
  envelope: EncryptedVaultEnvelope,
  passphrase: string
): Promise<T> {
  const salt = base64ToBytes(envelope.salt);
  const iv = base64ToBytes(envelope.iv);
  const ciphertext = base64ToBytes(envelope.ciphertext);
  const key = await deriveAes256Key(passphrase, salt);
  const plainBuffer = await crypto.subtle.decrypt(
    {name: 'AES-GCM', iv: toArrayBuffer(iv)},
    key,
    toArrayBuffer(ciphertext)
  );
  const text = new TextDecoder().decode(plainBuffer);
  return JSON.parse(text) as T;
}

export async function decryptTransportAes256<T>(
  sealed: SealedAesPayload,
  rawKeyBase64: string
): Promise<T> {
  const rawKeyBytes = base64ToBytes(rawKeyBase64);
  const iv = base64ToBytes(sealed.iv);
  const cipher = base64ToBytes(sealed.ciphertext);
  const tag = base64ToBytes(sealed.tag);

  // Web Crypto AES-GCM expects ciphertext + 16-byte authentication tag concatenated
  const combined = new Uint8Array(cipher.length + tag.length);
  combined.set(cipher, 0);
  combined.set(tag, cipher.length);

  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawKeyBytes),
    {name: 'AES-GCM', length: 256},
    false,
    ['decrypt']
  );

  const plainBuffer = await crypto.subtle.decrypt(
    {name: 'AES-GCM', iv: toArrayBuffer(iv), tagLength: 128},
    key,
    toArrayBuffer(combined)
  );
  return JSON.parse(new TextDecoder().decode(plainBuffer)) as T;
}

function getVaultKey(handle: string): string {
  return `${VAULT_STORAGE_PREFIX}${handle.trim().toLowerCase()}`;
}

let vaultGeneration = 0;

export function hasEncryptedBurnerVault(handle: string): boolean {
  try {
    return Boolean(localStorage.getItem(getVaultKey(handle)));
  } catch {
    return false;
  }
}

export async function saveEncryptedBurnerVault(
  handle: string,
  data: unknown,
  passphrase: string
): Promise<void> {
  const gen = vaultGeneration;
  try {
    const envelope = await encryptVaultAes256(data, passphrase);
    if (gen !== vaultGeneration) return;
    localStorage.setItem(getVaultKey(handle), JSON.stringify(envelope));
    for (const legacyKey of LEGACY_KEYS) {
      localStorage.removeItem(legacyKey);
    }
  } catch {
    // ignore storage quota errors
  }
}

export async function loadEncryptedBurnerVault<T>(
  handle: string,
  passphrase: string
): Promise<{found: boolean; data?: T; decryptFailed?: boolean}> {
  try {
    const raw = localStorage.getItem(getVaultKey(handle));
    if (!raw) return {found: false};
    const envelope = JSON.parse(raw) as EncryptedVaultEnvelope;
    if (envelope.alg !== 'AES-256-GCM' || !envelope.ciphertext) {
      return {found: false};
    }
    const data = await decryptVaultAes256<T>(envelope, passphrase);
    return {found: true, data};
  } catch {
    return {found: true, decryptFailed: true};
  }
}

export function terminateAllLocalRecords(): void {
  vaultGeneration += 1;
  try {
    const keysToRemove: string[] = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && (k.startsWith('findme_osint_') || k.startsWith('meridian_osint_'))) {
        keysToRemove.push(k);
      }
    }
    for (const k of keysToRemove) {
      localStorage.removeItem(k);
    }
    sessionStorage.clear();
  } catch {
    // ignore storage errors
  }
}

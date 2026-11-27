import crypto from 'node:crypto';
import { getDb } from '../db/database.ts';
import type { AiProviderKind } from '../types.ts';

function deriveAesKey(): Buffer | null {
  const raw = process.env.INBOXSEC_SECRETS_KEY;
  if (!raw || raw.trim().length === 0) return null;
  return crypto.createHash('sha256').update(raw, 'utf8').digest();
}

export function isSecretEncryptionConfigured(): boolean {
  return deriveAesKey() !== null;
}

export function maskApiKey(rawKey: string | null | undefined): string {
  if (!rawKey) return '';
  const trimmed = rawKey.trim();
  if (trimmed.length <= 6) {
    return '••••••';
  }
  const prefix = trimmed.includes('-') && trimmed.indexOf('-') <= 6 ? trimmed.slice(0, trimmed.indexOf('-') + 1) : '';
  const tail = trimmed.slice(-4);
  const maskLen = Math.max(8, Math.min(24, trimmed.length - prefix.length - 4));
  return `${prefix}${'•'.repeat(maskLen)}${tail}`;
}

export function encryptSecret(plaintext: string): { ciphertextB64: string; ivB64: string; authTagB64: string; keyHint: string } {
  const key = deriveAesKey();
  if (!key) {
    throw new Error(
      'Cannot store provider API key because INBOXSEC_SECRETS_KEY is not configured in the server environment. ' +
        'Set INBOXSEC_SECRETS_KEY (recommended 32+ characters) in .env or configure the provider API key via server environment variables.'
    );
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    ciphertextB64: ciphertext.toString('base64'),
    ivB64: iv.toString('base64'),
    authTagB64: authTag.toString('base64'),
    keyHint: maskApiKey(plaintext),
  };
}

export function decryptSecret(encrypted: { ciphertextB64: string; ivB64: string; authTagB64: string }): string {
  const key = deriveAesKey();
  if (!key) {
    throw new Error('INBOXSEC_SECRETS_KEY is not configured in the server environment to decrypt stored provider secrets.');
  }
  const iv = Buffer.from(encrypted.ivB64, 'base64');
  const authTag = Buffer.from(encrypted.authTagB64, 'base64');
  const ciphertext = Buffer.from(encrypted.ciphertextB64, 'base64');

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

export function saveEncryptedProviderSecret(providerId: string, rawKey: string): { keyHint: string } {
  const clean = rawKey.trim();
  if (!clean) {
    throw new Error('API key cannot be empty.');
  }
  const enc = encryptSecret(clean);
  const db = getDb();
  db.prepare(
    `INSERT INTO encrypted_provider_secrets (provider_id, ciphertext_b64, iv_b64, auth_tag_b64, key_hint, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(provider_id) DO UPDATE SET
       ciphertext_b64 = excluded.ciphertext_b64,
       iv_b64 = excluded.iv_b64,
       auth_tag_b64 = excluded.auth_tag_b64,
       key_hint = excluded.key_hint,
       updated_at = excluded.updated_at`
  ).run(providerId, enc.ciphertextB64, enc.ivB64, enc.authTagB64, enc.keyHint, new Date().toISOString());
  return { keyHint: enc.keyHint };
}

export function deleteProviderSecret(providerId: string): void {
  const db = getDb();
  db.prepare('DELETE FROM encrypted_provider_secrets WHERE provider_id = ?').run(providerId);
}

export function getEnvApiKeyForProvider(providerType: AiProviderKind): string | null {
  switch (providerType) {
    case 'gemini':
      return process.env.GEMINI_API_KEY?.trim() || null;
    case 'openai':
      return process.env.OPENAI_API_KEY?.trim() || null;
    case 'anthropic':
      return process.env.ANTHROPIC_API_KEY?.trim() || null;
    case 'openai_compatible':
      return process.env.OPENAI_COMPATIBLE_API_KEY?.trim() || process.env.OPENAI_API_KEY?.trim() || null;
    case 'groq':
      return process.env.GROQ_API_KEY?.trim() || null;
    case 'deepseek':
      return process.env.DEEPSEEK_API_KEY?.trim() || null;
    case 'mistral':
      return process.env.MISTRAL_API_KEY?.trim() || null;
    case 'xai':
      return process.env.XAI_API_KEY?.trim() || null;
    case 'ollama':
      return null;
    default:
      return null;
  }
}

export function getStoredSecretMetadata(providerId: string): { hasSavedSecret: boolean; keyHint: string | null } {
  const db = getDb();
  const row = db
    .prepare('SELECT key_hint FROM encrypted_provider_secrets WHERE provider_id = ?')
    .get(providerId) as { key_hint: string } | undefined;
  return {
    hasSavedSecret: Boolean(row),
    keyHint: row?.key_hint || null,
  };
}

export function resolveProviderApiKey(providerId: string, providerType: AiProviderKind): {
  apiKey: string | null;
  source: 'encrypted_db' | 'env' | 'none';
  error?: string;
} {
  const db = getDb();
  const row = db
    .prepare('SELECT ciphertext_b64, iv_b64, auth_tag_b64 FROM encrypted_provider_secrets WHERE provider_id = ?')
    .get(providerId) as { ciphertext_b64: string; iv_b64: string; auth_tag_b64: string } | undefined;

  if (row) {
    try {
      const decrypted = decryptSecret({
        ciphertextB64: row.ciphertext_b64,
        ivB64: row.iv_b64,
        authTagB64: row.auth_tag_b64,
      });
      return { apiKey: decrypted, source: 'encrypted_db' };
    } catch (err) {
      return {
        apiKey: null,
        source: 'none',
        error: (err as Error).message,
      };
    }
  }

  const envKey = getEnvApiKeyForProvider(providerType);
  if (envKey) {
    return { apiKey: envKey, source: 'env' };
  }

  return { apiKey: null, source: 'none' };
}

export function scrubSecretsFromError(message: string, candidateSecret?: string | null): string {
  let out = message || 'Unknown provider error';
  if (candidateSecret && candidateSecret.length > 4) {
    out = out.split(candidateSecret).join('[REDACTED_SECRET]');
  }
  return out
    .replace(/AIza[0-9A-Za-z_-]{10,}/g, '[REDACTED_KEY]')
    .replace(/sk-[0-9A-Za-z_-]{10,}/g, '[REDACTED_KEY]')
    .replace(/gsk_[0-9A-Za-z_-]{10,}/g, '[REDACTED_KEY]')
    .replace(/xai-[0-9A-Za-z_-]{10,}/g, '[REDACTED_KEY]')
    .replace(/Bearer\s+[0-9A-Za-z._-]+/gi, 'Bearer [REDACTED_TOKEN]');
}

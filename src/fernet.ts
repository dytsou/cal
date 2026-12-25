// Decrypts Fernet tokens (https://github.com/fernet/spec) with WebCrypto, so the Worker needs
// no npm dependency. Token layout: version | timestamp | IV | ciphertext | HMAC-SHA256.

const FERNET_VERSION = 0x80;
const MIN_TOKEN_BYTES = 1 + 8 + 16 + 32;

export function base64UrlToBytes(text: string) {
  const base64 = text.replaceAll('-', '+').replaceAll('_', '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  return Uint8Array.from(atob(padded), char => char.codePointAt(0)!);
}

export async function decryptFernet(token: string, key: string) {
  // The 32-byte key is split as the Fernet spec says: signing key first, encryption key second.
  const keyBytes = base64UrlToBytes(key);
  if (keyBytes.length !== 32) throw new Error('ENCRYPTION_KEY must decode to 32 bytes');

  const bytes = base64UrlToBytes(token);
  if (bytes.length < MIN_TOKEN_BYTES || bytes[0] !== FERNET_VERSION) {
    throw new Error('calendar URL is not a Fernet token');
  }

  const signingKey = await crypto.subtle.importKey(
    'raw',
    keyBytes.subarray(0, 16),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const valid = await crypto.subtle.verify(
    'HMAC',
    signingKey,
    bytes.subarray(-32),
    bytes.subarray(0, -32)
  );
  if (!valid) throw new Error('Fernet signature does not match ENCRYPTION_KEY');

  const aesKey = await crypto.subtle.importKey(
    'raw',
    keyBytes.subarray(16),
    { name: 'AES-CBC' },
    false,
    ['decrypt']
  );
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-CBC', iv: bytes.subarray(9, 25) },
    aesKey,
    bytes.subarray(25, -32)
  );
  return new TextDecoder().decode(plain);
}

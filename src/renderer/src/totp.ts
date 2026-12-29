/**
 * Pure WebCrypto RFC-6238 TOTP (6-digit 2FA) generator — zero dependencies.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

function decodeBase32(secret: string): Uint8Array {
  const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, '')
  if (!clean) {
    throw new Error('2FA 密钥为空或格式无效')
  }
  let bits = 0
  let value = 0
  const out: number[] = []
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch)
    if (idx === -1) continue
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return new Uint8Array(out)
}

export async function generateTotp(secret: string, stepSeconds = 30): Promise<{ code: string; remainingSec: number }> {
  const keyBytes = decodeBase32(secret)
  const nowSec = Math.floor(Date.now() / 1000)
  const counter = Math.floor(nowSec / stepSeconds)
  const remainingSec = stepSeconds - (nowSec % stepSeconds)

  const counterBuf = new ArrayBuffer(8)
  const view = new DataView(counterBuf)
  view.setUint32(0, Math.floor(counter / 0x100000000), false)
  view.setUint32(4, counter >>> 0, false)

  const keyBuf = keyBytes.buffer.slice(keyBytes.byteOffset, keyBytes.byteOffset + keyBytes.byteLength) as ArrayBuffer
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBuf,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  )
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, counterBuf))
  const offset = sig[sig.length - 1] & 0x0f
  const binCode =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff)
  const code = String(binCode % 1_000_000).padStart(6, '0')
  return { code, remainingSec }
}

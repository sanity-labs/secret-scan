/**
 * Tests for custom detection rules (src/custom-rules.ts).
 *
 * These rules supplement TruffleHog with patterns for chat-specific contexts.
 * Biased toward over-detection: false positives are a 1-second revert,
 * missed secrets are a security failure.
 */

import { describe, it, expect } from 'vitest'
import { scan, shannonEntropy } from '../src/index.js'

function randomChars(n: number, charset?: string): string {
  const chars = charset || 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
  let result = ''
  for (let i = 0; i < n; i++) result += chars[Math.floor(Math.random() * chars.length)]
  return result
}

// ─── Generic sk- catch-all ──────────────────────────────────────────────

describe('generic-sk-secret', () => {
  it('detects long sk- keys with high entropy', () => {
    const key = 'sk-' + randomChars(50)
    const results = scan(key)
    expect(results.length).toBeGreaterThan(0)
    // Could be caught by openai, anthropic, or generic-sk-secret
    expect(results[0].text).toContain('sk-')
  })

  it('does not detect short sk- strings', () => {
    const results = scan('sk-project-name')
    expect(results).toHaveLength(0)
  })

  it('does not detect low-entropy sk- strings', () => {
    // Repeated pattern = low entropy
    const results = scan('sk-' + 'abcabc'.repeat(10))
    // May or may not match depending on entropy threshold
    if (results.length > 0) {
      const entropy = shannonEntropy(results[0].text)
      expect(entropy).toBeGreaterThan(3)
    }
  })
})

// ─── Database connection strings ────────────────────────────────────────

describe('database-connection-string', () => {
  it('detects postgres:// with credentials', () => {
    const results = scan('postgres://admin:s3cretP4ss@db.example.com:5432/mydb')
    expect(results.length).toBeGreaterThan(0)
    expect(results[0].rule).toMatch(/postgres|database/)
  })

  it('detects mysql:// with credentials', () => {
    const results = scan('mysql://root:password@mysql.example.com:3306/mydb')
    expect(results.length).toBeGreaterThan(0)
    expect(results[0].rule).toMatch(/mysql|database/)
  })

  it('detects mongodb+srv:// with credentials', () => {
    const results = scan('mongodb+srv://user:pass@cluster0.abc123.mongodb.net/mydb')
    expect(results.length).toBeGreaterThan(0)
    expect(results[0].rule).toMatch(/mongodb|database/)
  })

  it('detects redis:// with credentials', () => {
    const results = scan('redis://default:mypassword@redis-12345.c1.us-east-1-2.ec2.cloud.redislabs.com:12345')
    expect(results.length).toBeGreaterThan(0)
    expect(results[0].rule).toMatch(/redis|database/)
  })

  it('detects amqp:// with credentials', () => {
    const results = scan('amqp://user:pass@rabbitmq.example.com:5672/vhost')
    expect(results.length).toBeGreaterThan(0)
    expect(results[0].rule).toMatch(/amqp|rabbitmq|database/)
  })
})

// ─── Bearer tokens ──────────────────────────────────────────────────────

describe('bearer-token', () => {
  it('detects "Bearer <token>"', () => {
    const token = randomChars(40)
    const results = scan(`Bearer ${token}`)
    expect(results.length).toBeGreaterThan(0)
    expect(results[0].rule).toBe('bearer-token')
  })

  it('detects "Authorization: Bearer <token>"', () => {
    const token = randomChars(40)
    const results = scan(`Authorization: Bearer ${token}`)
    expect(results.length).toBeGreaterThan(0)
    expect(results[0].rule).toBe('bearer-token')
  })

  it('detects Bearer with JWT', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789'
    const results = scan(`Bearer ${jwt}`)
    expect(results.length).toBeGreaterThan(0)
    // Could be caught by jwt or bearer-token
  })

  it('does not detect "Bearer" alone', () => {
    const results = scan('Bearer')
    expect(results).toHaveLength(0)
  })

  it('does not detect "Bearer <short>"', () => {
    const results = scan('Bearer abc')
    expect(results).toHaveLength(0)
  })
})

// ─── Generic key/secret assignment (entropy sweep) ──────────────────────

describe('generic-secret-assignment', () => {
  // Regression: the Sanity pluginSecrets dump leaked an apiToken (UUID-shaped)
  // and an apiKey (64 hex) that matched no vendor rule, because entropy was
  // only ever used to *filter* regex matches, never to *find* bare tokens.
  it('detects a UUID-shaped token assigned to apiToken', () => {
    const results = scan('"apiToken":"8a6047bb-941d-4546-b2f2-b4fee5ee8b3c"')
    expect(results.length).toBeGreaterThan(0)
    expect(results.some((s) => s.text === '8a6047bb-941d-4546-b2f2-b4fee5ee8b3c')).toBe(true)
  })

  it('detects a 64-hex value assigned to apiKey', () => {
    const results = scan('"apiKey":"02ef87d9b0d797a6923f1db03b2ba7b7b7ec86058f616f0b15518648f65646ef"')
    expect(results.length).toBeGreaterThan(0)
    expect(results[0].text).toBe('02ef87d9b0d797a6923f1db03b2ba7b7b7ec86058f616f0b15518648f65646ef')
  })

  it('finds both secrets in a pluginSecrets NDJSON blob', () => {
    const blob =
      '{"_id":"secrets.helpCenter","_type":"pluginSecrets","secrets":{"apiToken":"8a6047bb-941d-4546-b2f2-b4fee5ee8b3c","apiUrl":"https://vendor-portal-api.fashionnova.com/public-api"}}\n' +
      '{"_id":"secrets.helixHelpCenter","_type":"pluginSecrets","secrets":{"apiKey":"02ef87d9b0d797a6923f1db03b2ba7b7b7ec86058f616f0b15518648f65646ef","apiUrl":"https://api-po-service.prod.fnovasystems.com"}}'
    const results = scan(blob)
    expect(results.some((s) => s.text === '8a6047bb-941d-4546-b2f2-b4fee5ee8b3c')).toBe(true)
    expect(results.some((s) => s.text === '02ef87d9b0d797a6923f1db03b2ba7b7b7ec86058f616f0b15518648f65646ef')).toBe(true)
  })

  it('detects various qualified key-name assignments', () => {
    const cases = [
      'client_secret: "9f8b7c6d5e4a3b2c1d0e9f8a7b6c5d4e"',
      'ACCESS_TOKEN=ghijKL9012mnopQR3456stuvWX7890yzAB',
      '"auth_token":"a1b2c3d4e5f60718293a4b5c6d7e8f90"',
      'secret_key = AbCdEf0123456789GhIjKlMnOpQrStUv',
    ]
    for (const c of cases) {
      expect(scan(c).length, c).toBeGreaterThan(0)
    }
  })

  it('catches short (8-11 char) high-entropy keys, filtered by entropy not length', () => {
    // The entropy gate (>=3.0) is the real floor: a value <8 chars can never
    // reach it (entropy <= log2(length)), so the length minimum is 8, not 12.
    expect(scan('"apiKey":"aB3dEf9h"').length).toBeGreaterThan(0)       // 8 chars, H=3.0
    expect(scan('api_token = "k7Qp2wZ9x"').length).toBeGreaterThan(0)   // 9 chars
    expect(scan('client_secret: "9f8b7c6d5e4"').length).toBeGreaterThan(0) // 11 chars
  })

  it('rejects values too short or too low-entropy to be secrets', () => {
    expect(scan('"apiKey":"abc123"')).toHaveLength(0)   // 6 chars
    expect(scan('"apiKey":"deploy1"')).toHaveLength(0)  // 7 chars
    expect(scan('"token":"aaaaaaaa"')).toHaveLength(0)  // 8 chars, low entropy
  })

  it('is marked medium confidence', () => {
    const results = scan('"apiKey":"02ef87d9b0d797a6923f1db03b2ba7b7b7ec86058f616f0b15518648f65646ef"')
    const hit = results.find((s) => s.rule === 'generic-secret-assignment')
    expect(hit?.confidence).toBe('medium')
  })

  // Non-secret structural fields with high entropy must NOT trip the rule.
  // These have entropy just as high as real tokens (3.7–4.2); the key name
  // is the only signal, so bare `key`/`_rev`/`_id`/`sha1hash` are excluded.
  it('does not flag Sanity structural fields', () => {
    const cases = [
      '"_key":"66b79a5d9cea"',
      '"_key":"yQhmRe79z6YQWFk7MkZqR"',
      '"_rev":"iuHcenHQR1lKKDdRPzAO83"',
      '"_id":"115985aa-43bd-4eaf-95b1-f33cec25a486"',
      '"assetId":"3dc2a4e1e14a0ba5091b10d5fc7cf39c8fe35f77"',
      '"sha1hash":"3dc2a4e1e14a0ba5091b10d5fc7cf39c8fe35f77"',
      '"_ref":"image-3dc2a4e1e14a0ba5091b10d5fc7cf39c8fe35f77-260x194-jpg"',
    ]
    for (const c of cases) {
      expect(scan(c), c).toHaveLength(0)
    }
  })

  it('does not flag a URL assigned to apiUrl', () => {
    const results = scan('"apiUrl":"https://api-po-service.prod.fnovasystems.com"')
    expect(results).toHaveLength(0)
  })

  it('suppresses obvious placeholders', () => {
    const cases = [
      '"apiKey":"your_api_key_here"',
      'password: "password"',
      'token = true',
      'api_secret = "REPLACE_ME_example"',
    ]
    for (const c of cases) {
      expect(scan(c), c).toHaveLength(0)
    }
  })

  it('does not flag prose that merely mentions keys/tokens', () => {
    const cases = [
      'the api key is stored in your vault',
      'Set your access token in the settings.',
      'Please rotate the secret before Friday.',
    ]
    for (const c of cases) {
      expect(scan(c), c).toHaveLength(0)
    }
  })
})

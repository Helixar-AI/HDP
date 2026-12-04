// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest'
import { exportPublicKey, generateKeyPair, issueToken } from '@helixar_ai/hdp'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const packageDir = resolve(import.meta.dirname, '..')
const hdpBin = join(packageDir, 'dist', 'hdp.js')
const validateBin = join(packageDir, 'dist', 'cli.js')
const vectorsPath = resolve(packageDir, '../../tests/vectors/pq/hdp-02-tokens.json')
const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8')) as {
  cases: Array<{
    id: string
    token: unknown
    key: { alg: string; publicKey: string; kid?: string }
  }>
}
const edVector = vectors.cases.find(vector => vector.id === 'pos-Ed25519-0')!

function run(bin: string, args: string[]) {
  const result = spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8', cwd: packageDir })
  return { stdout: result.stdout ?? '', stderr: result.stderr ?? '', exitCode: result.status ?? 1 }
}

function runExecutable(bin: string, args: string[]) {
  chmodSync(bin, 0o755)
  const result = spawnSync(bin, args, { encoding: 'utf8', cwd: packageDir })
  return { stdout: result.stdout ?? '', stderr: result.stderr ?? '', exitCode: result.status ?? 1 }
}

function withTempDirectory<T>(runInDirectory: (directory: string) => T): T {
  const directory = mkdtempSync(join(tmpdir(), 'hdp-cli-test-'))
  try {
    return runInDirectory(directory)
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
}

describe('hdp CLI', () => {
  it('executes the hdp bin directly with its Node hashbang', () => {
    withTempDirectory(directory => {
      const source = readFileSync(join(packageDir, 'src', 'hdp.ts'), 'utf8')
      expect(source.startsWith('#!/usr/bin/env node\n')).toBe(true)
      const output = join(directory, 'key.json')
      const result = runExecutable(hdpBin, ['keygen', '--alg', 'Ed25519', '--out', output])
      expect(result.exitCode).toBe(0)
      expect(JSON.parse(readFileSync(output, 'utf8')).alg).toBe('Ed25519')
    })
  })

  it('keygen writes an ML-DSA-65-Ed25519 public key with 2,646 base64url characters', () => {
    withTempDirectory(directory => {
      const output = join(directory, 'key.json')
      const result = run(hdpBin, ['keygen', '--alg', 'ML-DSA-65-Ed25519', '--out', output])
      expect(result.exitCode).toBe(0)
      const key = JSON.parse(readFileSync(output, 'utf8'))
      expect(key.alg).toBe('ML-DSA-65-Ed25519')
      expect(key.kid).toEqual(expect.any(String))
      expect(key.pub).toHaveLength(2646)
      expect(key.priv).toMatch(/^[A-Za-z0-9_-]+$/)
    })
  })

  it('keygen writes an Ed25519 OKP JWK', () => {
    withTempDirectory(directory => {
      const output = join(directory, 'key.jwk')
      const result = run(hdpBin, ['keygen', '--alg', 'Ed25519', '--format', 'jwk', '--out', output])
      expect(result.exitCode).toBe(0)
      expect(JSON.parse(readFileSync(output, 'utf8'))).toMatchObject({ kty: 'OKP', crv: 'Ed25519' })
    })
  })

  it('refuses JWK export for composite algorithms', () => {
    const result = run(hdpBin, ['keygen', '--alg', 'ML-DSA-65-Ed25519', '--format', 'jwk', '--out', 'unused.jwk'])
    expect(result.exitCode).toBe(2)
    expect(result.stderr).toContain('JWK export supports Ed25519 only')
  })

  it('refuses an existing key output without --force and leaves it unchanged', () => {
    withTempDirectory(directory => {
      const output = join(directory, 'existing.json')
      const original = '{"preserve":"existing key file"}\n'
      writeFileSync(output, original, { mode: 0o644 })
      chmodSync(output, 0o644)
      const result = run(hdpBin, ['keygen', '--alg', 'Ed25519', '--out', output])
      expect(result.exitCode).toBe(2)
      expect(readFileSync(output, 'utf8')).toBe(original)
    })
  })

  it('replaces a key output with --force using mode 0600', () => {
    withTempDirectory(directory => {
      const output = join(directory, 'existing.json')
      writeFileSync(output, '{"old":"contents"}\n', { mode: 0o644 })
      chmodSync(output, 0o644)
      const result = run(hdpBin, ['keygen', '--alg', 'Ed25519', '--force', '--out', output])
      expect(result.exitCode).toBe(0)
      expect(statSync(output).mode & 0o777).toBe(0o600)
      expect(JSON.parse(readFileSync(output, 'utf8'))).toMatchObject({ alg: 'Ed25519' })
    })
  })

  it('verify strict reports the policy rejection for the 0.1 vector', () => {
    withTempDirectory(directory => {
      const tokenPath = join(directory, 'token.json')
      writeFileSync(tokenPath, JSON.stringify(edVector.token))
      const result = run(hdpBin, [
        'verify', '--pub', edVector.key.publicKey, '--alg', edVector.key.alg,
        '--status', 'active', '--policy', 'strict', tokenPath,
      ])
      expect(result.exitCode).toBe(1)
      expect(result.stderr).toContain('failedStep=2')
      expect(result.stderr).toContain('ALGORITHM_NOT_ACCEPTED')
    })
  })

  it('verify prints a warning for a classical result under transition', () => {
    withTempDirectory(directory => {
      const tokenPath = join(directory, 'token.json')
      writeFileSync(tokenPath, JSON.stringify(edVector.token))
      const result = run(hdpBin, [
        'verify', '--pub', edVector.key.publicKey, '--alg', edVector.key.alg,
        '--policy', 'transition', tokenPath,
      ])
      expect(result.exitCode).toBe(0)
      expect(result.stdout).toContain('algorithmClass: classical')
      expect(result.stdout).toContain('Warning: classical algorithm')
    })
  })

  it('verify accepts a valid ML-DSA-65-Ed25519 token', async () => {
    const keys = await generateKeyPair('ML-DSA-65-Ed25519')
    const token = await issueToken({
      sessionId: 'sess-cli-composite',
      principal: { id: 'cli-user', id_type: 'opaque' },
      scope: { intent: 'Composite CLI verification', data_classification: 'public', network_egress: false, persistence: false },
      signingKey: keys.privateKey,
      keyId: 'cli-composite-key',
      alg: keys.alg,
    })
    withTempDirectory(directory => {
      const tokenPath = join(directory, 'token.json')
      writeFileSync(tokenPath, JSON.stringify(token))
      const result = run(hdpBin, [
        'verify', '--pub', exportPublicKey(keys.publicKey), '--alg', keys.alg,
        '--policy', 'strict', tokenPath,
      ])
      expect(result.exitCode).toBe(0)
      expect(result.stdout).toContain('algorithmClass: composite')
      expect(result.stdout).not.toContain('Warning: classical algorithm')
    })
  })

  it('verify reports malformed token JSON as a step 0 schema error', async () => {
    const keys = await generateKeyPair('ML-DSA-65-Ed25519')
    withTempDirectory(directory => {
      const tokenPath = join(directory, 'malformed.json')
      writeFileSync(tokenPath, '{ invalid json')
      const result = run(hdpBin, [
        'verify', '--pub', exportPublicKey(keys.publicKey), '--alg', keys.alg, tokenPath,
      ])
      expect(result.exitCode).toBe(1)
      expect(result.stderr).toContain('failedStep=0')
      expect(result.stderr).toContain('SCHEMA_INVALID')
    })
  })

  it('unknown command flags exit with usage code 2', () => {
    const result = run(hdpBin, ['verify', '--not-an-option', 'value'])
    expect(result.exitCode).toBe(2)
    expect(result.stderr).toContain('unknown option --not-an-option')
  })

  it('inspect without a key lists the policies that accept the algorithm', () => {
    withTempDirectory(directory => {
      const tokenPath = join(directory, 'token.json')
      writeFileSync(tokenPath, JSON.stringify(edVector.token))
      const result = run(hdpBin, ['inspect', tokenPath])
      expect(result.exitCode).toBe(0)
      expect(result.stdout).toContain('version: 0.1')
      expect(result.stdout).toContain('alg: Ed25519')
      expect(result.stdout).toContain('algorithmClass: classical')
      expect(result.stdout).toContain('hopCount: 0')
      expect(result.stdout).toContain('acceptedPolicies: legacy, transition')
    })
  })

  it('inspect with a key includes verification results for every policy', () => {
    withTempDirectory(directory => {
      const tokenPath = join(directory, 'token.json')
      writeFileSync(tokenPath, JSON.stringify(edVector.token))
      const result = run(hdpBin, [
        'inspect', '--pub', edVector.key.publicKey, '--alg', edVector.key.alg, tokenPath,
      ])
      expect(result.exitCode).toBe(0)
      expect(result.stdout).toContain('legacy: {"valid":true,"algorithmClass":"classical"}')
      expect(result.stdout).toContain('transition: {"valid":true,"algorithmClass":"classical"}')
      expect(result.stdout).toContain('strict: {"valid":false,"failedStep":2,"error":{"code":"ALGORITHM_NOT_ACCEPTED"')
    })
  })

  it('hdp-validate accepts a well-formed 0.2 token', async () => {
    const keys = await generateKeyPair('ML-DSA-65-Ed25519')
    const token = await issueToken({
      sessionId: 'sess-cli-02',
      principal: { id: 'cli-user', id_type: 'opaque' },
      scope: { intent: 'CLI version test', data_classification: 'public', network_egress: false, persistence: false },
      signingKey: keys.privateKey,
      keyId: 'cli-02-key',
      alg: keys.alg,
    })
    withTempDirectory(directory => {
      const tokenPath = join(directory, 'token.json')
      writeFileSync(tokenPath, JSON.stringify(token))
      const result = run(validateBin, [tokenPath])
      expect(result.exitCode).toBe(0)
      expect(result.stdout).toContain('✓ VALID')
    })
  })
})

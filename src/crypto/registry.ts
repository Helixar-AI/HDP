/**
 * KeyRegistry is a lightweight in-process key store for mapping kid to a trusted key.
 *
 * Intended for agent frameworks without existing PKI infrastructure.
 * For production use, back this with a secrets manager or a well-known endpoint.
 *
 * Well-known endpoint format (serve at /.well-known/hdp-keys.json):
 *   { "keys": [ { "kid": "...", "alg": "Ed25519", "pub": "<base64url>" } ] }
 */
import { ALGORITHMS, type HdpAlg, type TrustedKey } from './algorithms.js'
import { importPublicKey, exportPublicKey } from './keys.js'

export interface WellKnownKey {
  kid: string
  alg: HdpAlg
  pub: string // base64url-encoded public key
}

export interface WellKnownKeyDocument {
  keys: WellKnownKey[]
}

export interface SkippedWellKnownKey {
  kid: string
  alg: string
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) return false
  }
  return true
}

function classicalComponent(publicKey: Uint8Array, alg: HdpAlg): Uint8Array {
  const info = ALGORITHMS[alg]
  const length = info.trad === 'Ed25519' ? 32 : 97
  return publicKey.subarray(publicKey.length - length)
}

export class KeyRegistry {
  private keys = new Map<string, TrustedKey>()

  /** Register one public key and algorithm by kid. */
  register(
    kid: string,
    publicKey: Uint8Array,
    alg: HdpAlg = 'Ed25519',
    status: TrustedKey['status'] = 'active',
  ): void {
    const info = ALGORITHMS[alg]
    if (!info) throw new Error(`Unsupported algorithm '${String(alg)}' for kid '${kid}'`)
    if (publicKey.length !== info.publicKeyLength) {
      throw new Error(
        `Invalid ${alg} public key for kid '${kid}': expected ${info.publicKeyLength} bytes, got ${publicKey.length}`,
      )
    }

    const existingForKid = this.keys.get(kid)
    if (existingForKid && existingForKid.alg !== alg) {
      throw new Error(`kid '${kid}' is already registered with algorithm ${existingForKid.alg}`)
    }

    for (const [existingKid, existing] of this.keys) {
      if (existingKid === kid) continue
      if (existing.alg !== alg && equalBytes(existing.publicKey, publicKey)) {
        throw new Error(`public key bytes for kid '${kid}' are already registered under ${existing.alg}`)
      }

      if (info.class === 'composite' && existing.alg === 'Ed25519'
        && equalBytes(classicalComponent(publicKey, alg), existing.publicKey)) {
        throw new Error(`composite key for kid '${kid}' reuses the registered Ed25519 classical component`)
      }

      if (alg === 'Ed25519' && existing.alg !== 'Ed25519'
        && equalBytes(publicKey, classicalComponent(existing.publicKey, existing.alg))) {
        throw new Error(`Ed25519 key for kid '${kid}' is the classical component of registered composite key '${existingKid}'`)
      }
    }

    this.keys.set(kid, { kid, alg, publicKey: publicKey.slice(), status })
  }

  /** Resolve a kid to its public key. Returns null if not found. */
  resolve(kid: string): Uint8Array | null {
    return this.keys.get(kid)?.publicKey ?? null
  }

  /** Resolve a kid to its registered algorithm, key, and status. */
  resolveEntry(kid: string): TrustedKey | null {
    const entry = this.keys.get(kid)
    return entry === undefined ? null : { ...entry, publicKey: entry.publicKey.slice() }
  }

  /** Remove a key from the registry; this does not revoke any token. */
  revoke(kid: string): void {
    this.keys.delete(kid)
  }

  /** List all registered kids. */
  kids(): string[] {
    return [...this.keys.keys()]
  }

  /** Export the registry as a well-known key document. */
  exportWellKnown(): WellKnownKeyDocument {
    return {
      keys: [...this.keys.entries()].map(([kid, { alg, publicKey }]) => ({
        kid,
        alg,
        pub: exportPublicKey(publicKey),
      })),
    }
  }

  /** Load known algorithms and return entries skipped because their alg is unknown. */
  loadWellKnown(doc: WellKnownKeyDocument): { skipped: SkippedWellKnownKey[] } {
    const skipped: SkippedWellKnownKey[] = []
    for (const entry of doc.keys) {
      if (typeof entry.alg !== 'string' || !Object.prototype.hasOwnProperty.call(ALGORITHMS, entry.alg)) {
        skipped.push({ kid: entry.kid, alg: String(entry.alg) })
        continue
      }
      const alg = entry.alg as HdpAlg
      const pubKey = importPublicKey(entry.pub)
      this.register(entry.kid, pubKey, alg)
    }
    return { skipped }
  }
}

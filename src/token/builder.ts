import { v4 as uuidv4 } from 'uuid'
import { ALGORITHMS, type HdpAlg } from '../crypto/algorithms.js'
import type { HdpPrincipal, HdpScope, UnsignedToken } from '../types/token.js'

export class TokenBuilder {
  private _principal?: HdpPrincipal
  private _scope?: HdpScope
  private _alg: HdpAlg = 'Ed25519'
  private _fixed?: { tokenId: string; now: number }
  // SDK fallback for backwards compatibility; HDP itself defines no default lifetime.
  private _expiresInMs = 24 * 60 * 60 * 1000

  constructor(private readonly sessionId: string) {}

  principal(p: HdpPrincipal): this {
    this._principal = p
    return this
  }

  scope(s: HdpScope): this {
    this._scope = s
    return this
  }

  alg(alg: HdpAlg): this {
    this._alg = alg
    return this
  }

  /** Supply stable identity and time values for deterministic vector fixtures. */
  fixed(values: { tokenId: string; now: number }): this {
    this._fixed = values
    return this
  }

  expiresInMs(ms: number): this {
    this._expiresInMs = ms
    return this
  }

  build(): UnsignedToken {
    if (!this._principal) throw new Error('principal is required')
    if (!this._scope) throw new Error('scope is required')
    if (this.sessionId.length === 0) throw new Error('session_id must not be empty')
    if (!Number.isSafeInteger(this._expiresInMs) || this._expiresInMs <= 0) {
      throw new Error('expiresInMs must be a positive safe integer')
    }
    if (
      this._scope.max_hops !== undefined &&
      (!Number.isSafeInteger(this._scope.max_hops) || this._scope.max_hops < 1)
    ) {
      throw new Error('scope.max_hops must be a positive safe integer when present')
    }
    const algInfo = ALGORITHMS[this._alg]
    if (!algInfo) throw new Error(`Unsupported HDP algorithm: ${String(this._alg)}`)
    const version = algInfo.versions[0]
    const now = this._fixed?.now ?? Date.now()
    const tokenId = this._fixed?.tokenId ?? uuidv4()
    if (!Number.isSafeInteger(now + this._expiresInMs)) {
      throw new Error('expires_at exceeds the maximum safe JSON integer')
    }
    return {
      hdp: version,
      header: {
        token_id: tokenId,
        issued_at: now,
        expires_at: now + this._expiresInMs,
        session_id: this.sessionId,
        version,
      },
      principal: this._principal,
      scope: this._scope,
      chain: [],
    }
  }
}

import { TokenBuilder } from './builder.js'
import { signRoot } from '../crypto/sign.js'
import type { HdpAlg } from '../crypto/algorithms.js'
import type { HdpPrincipal, HdpScope, HdpToken } from '../types/token.js'

export interface IssueTokenOptions {
  sessionId: string
  principal: HdpPrincipal
  scope: HdpScope
  signingKey: Uint8Array
  keyId: string
  alg?: HdpAlg
  /** Issuer-selected lifetime. The SDK currently falls back to 24h; HDP defines no protocol default. */
  expiresInMs?: number
}

export async function issueToken(opts: IssueTokenOptions): Promise<HdpToken> {
  const unsigned = new TokenBuilder(opts.sessionId)
    .principal(opts.principal)
    .scope(opts.scope)
    .alg(opts.alg ?? 'Ed25519')
    .expiresInMs(opts.expiresInMs ?? 24 * 60 * 60 * 1000)
    .build()

  const signature = await signRoot(unsigned as any, opts.signingKey, opts.keyId, opts.alg ?? 'Ed25519')
  return { ...unsigned, signature }
}

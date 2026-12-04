// SPDX-License-Identifier: Apache-2.0

export type HdpAlg = 'Ed25519' | 'ML-DSA-65-Ed25519' | 'ML-DSA-87-ES384'
export type CompositeAlg = Exclude<HdpAlg, 'Ed25519'>
export type AlgClass = 'classical' | 'composite'

export interface AlgInfo {
  alg: HdpAlg
  class: AlgClass
  versions: readonly ('0.1' | '0.2')[]
  label?: string
  ph?: 'SHA-512'
  mldsa?: 'ML-DSA-65' | 'ML-DSA-87'
  trad: 'Ed25519' | 'ECDSA-P384-SHA384'
  tradSigEncoding: 'raw' | 'der'
  publicKeyLength: number
  sigLength: number | { min: number; max: number }
  implemented: boolean
}

export const ALGORITHMS: Readonly<Record<HdpAlg, AlgInfo>> = {
  Ed25519: {
    alg: 'Ed25519',
    class: 'classical',
    versions: ['0.1'],
    trad: 'Ed25519',
    tradSigEncoding: 'raw',
    publicKeyLength: 32,
    sigLength: 64,
    implemented: true,
  },
  'ML-DSA-65-Ed25519': {
    alg: 'ML-DSA-65-Ed25519',
    class: 'composite',
    versions: ['0.2'],
    label: 'COMPSIG-MLDSA65-Ed25519-SHA512',
    ph: 'SHA-512',
    mldsa: 'ML-DSA-65',
    trad: 'Ed25519',
    tradSigEncoding: 'raw',
    publicKeyLength: 1984,
    sigLength: 3373,
    implemented: true,
  },
  'ML-DSA-87-ES384': {
    alg: 'ML-DSA-87-ES384',
    class: 'composite',
    versions: ['0.2'],
    label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512',
    ph: 'SHA-512',
    mldsa: 'ML-DSA-87',
    trad: 'ECDSA-P384-SHA384',
    tradSigEncoding: 'der',
    publicKeyLength: 2689,
    sigLength: { min: 4635, max: 4731 },
    implemented: false,
  },
}

export interface TrustedKey {
  kid?: string
  alg: HdpAlg
  publicKey: Uint8Array
  status: 'active' | 'retired'
}

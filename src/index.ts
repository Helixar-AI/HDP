// HDP Reference Implementation — Public API
// Spec: https://helixar.ai/labs/hdp

// Types
export type {
  HdpToken, HdpHeader, HdpPrincipal, HdpScope, HdpSignature, UnsignedToken
} from './types/token.js'
export type { HdpAlg, CompositeAlg, AlgClass, AlgInfo, TrustedKey } from './crypto/algorithms.js'
export { ALGORITHMS } from './crypto/algorithms.js'
export type { HopRecord, UnsignedHopRecord, ChainExtensionRequest, ReAuthRequest } from './types/chain.js'
export type {
  ScopeConstraint, TimeWindowConstraint, ResourceLimitConstraint,
  ActionCountConstraint, DataClassification, AgentType, PrincipalIdType
} from './types/constraints.js'
export {
  HdpError, HdpTokenExpiredError, HdpSignatureInvalidError,
  HdpTokenNotYetValidError, HdpTokenRevokedError,
  HdpUnsupportedVersionError, HdpVersionMismatchError,
  HdpAlgorithmVersionMismatchError, HdpKeyAlgorithmMismatchError, HdpAlgorithmNotAcceptedError,
  HdpChainIntegrityError, HdpSessionMismatchError, HdpPresenterMismatchError,
  HdpMaxHopsExceededError, HdpSchemaError
} from './types/errors.js'

// Schema validation
export { validateToken } from './schema/validator.js'

// Key management
export { generateKeyPair, exportPublicKey, importPublicKey, exportPrivateKey, importPrivateKey } from './crypto/keys.js'
export { KeyRegistry } from './crypto/registry.js'
export type { WellKnownKey, WellKnownKeyDocument, SkippedWellKnownKey } from './crypto/registry.js'
export type { KeyPair } from './crypto/keys.js'

// Token lifecycle
export { TokenBuilder } from './token/builder.js'
export { issueToken } from './token/issuer.js'
export type { IssueTokenOptions } from './token/issuer.js'
export { verifyToken } from './token/verifier.js'
export {
  auditToken,
  computeTokenDigest,
} from './token/verifier.js'
export type {
  IntegrityStep,
  VerificationPolicy,
  TokenInput,
  VerificationOptions,
  VerificationResult,
  AuditOptions,
  AuditReport,
} from './token/verifier.js'
export { issueSupersedingToken, issueReAuthToken } from './token/reauth.js'
export type {
  SupersedingTokenOptions,
  SupersedingToken,
  ReAuthOptions,
  ReAuthToken,
} from './token/reauth.js'

// Multi-principal delegation
export { verifyPrincipalChain } from './token/multi-principal.js'
export type {
  PrincipalChainEntry,
  PrincipalChainVerificationOptions,
  PrincipalChainVerificationResult,
  CoAuthorizationRequest,
} from './token/multi-principal.js'

// Chain management
export { extendChain } from './chain/extender.js'
export { validateChain } from './chain/validator.js'

// Transport
export {
  encodeHeader,
  decodeHeader,
  HDP_HEADER,
  HDP_REF_HEADER,
  HDP_LEGACY_HEADER,
  HDP_LEGACY_REF_HEADER,
} from './transport/http.js'
export type { TokenStore } from './transport/store.js'
export { InMemoryTokenStore } from './transport/store.js'
export {
  storeToken,
  storeTokenByReference,
  resolveToken,
  contentAddressedReference,
  TokenReferenceIntegrityError,
} from './transport/reference.js'
export type { TokenReferenceHash } from './transport/token-reference.js'

// Privacy
export { stripPrincipal, buildAuditSafe, redactPii } from './privacy/redactor.js'
export type { AuditSafeToken } from './privacy/redactor.js'
export { isRetentionExpired, deleteToken } from './privacy/retention.js'

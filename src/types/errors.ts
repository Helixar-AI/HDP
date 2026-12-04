export class HdpError extends Error {
  constructor(message: string, public readonly code: string) {
    super(message)
    this.name = 'HdpError'
  }
}

function formatTimestamp(timestamp: number): string {
  const date = new Date(timestamp)
  return Number.isNaN(date.getTime()) ? String(timestamp) : date.toISOString()
}

/** @deprecated Expiry is reported during audit and does not invalidate a record. */
export class HdpTokenExpiredError extends HdpError {
  constructor(expiresAt: number) {
    super(`Token expired at ${formatTimestamp(expiresAt)}`, 'TOKEN_EXPIRED')
  }
}

/** @deprecated Issuance time does not affect record integrity verification. */
export class HdpTokenNotYetValidError extends HdpError {
  constructor(issuedAt: number) {
    super(`Token is not valid before ${formatTimestamp(issuedAt)}`, 'TOKEN_NOT_YET_VALID')
  }
}

/** @deprecated Revocation state is not part of HDP record integrity verification. */
export class HdpTokenRevokedError extends HdpError {
  constructor(tokenId: string) {
    super(`Token has been revoked: ${tokenId}`, 'TOKEN_REVOKED')
  }
}

export class HdpUnsupportedVersionError extends HdpError {
  constructor(version: unknown) {
    super(`Unsupported HDP version: ${String(version)}`, 'UNSUPPORTED_VERSION')
  }
}

export class HdpVersionMismatchError extends HdpError {
  constructor(hdp: unknown, headerVersion: unknown) {
    super(`Token version mismatch: hdp=${String(hdp)}, header.version=${String(headerVersion)}`, 'VERSION_MISMATCH')
  }
}

export class HdpAlgorithmVersionMismatchError extends HdpError {
  constructor(alg: string, version: string) {
    super(`Algorithm '${alg}' is not registered for HDP version ${version}`, 'ALGORITHM_VERSION_MISMATCH')
  }
}

export class HdpKeyAlgorithmMismatchError extends HdpError {
  constructor(detail = 'no trusted key') {
    super(`Trusted key mismatch: ${detail}`, 'KEY_ALGORITHM_MISMATCH')
  }
}

export class HdpAlgorithmNotAcceptedError extends HdpError {
  constructor(detail: string) {
    super(`Algorithm not accepted: ${detail}`, 'ALGORITHM_NOT_ACCEPTED')
  }
}

export class HdpSignatureInvalidError extends HdpError {
  constructor(detail: string) {
    super(`Signature invalid: ${detail}`, 'SIGNATURE_INVALID')
  }
}

export class HdpChainIntegrityError extends HdpError {
  constructor(detail: string) {
    super(`CHAIN_INTEGRITY: Chain integrity failure: ${detail}`, 'CHAIN_INTEGRITY')
  }
}

/** @deprecated Session mismatch is reported during audit and does not invalidate a record. */
export class HdpSessionMismatchError extends HdpError {
  constructor() {
    super('Token session_id does not match current session', 'SESSION_MISMATCH')
  }
}

/** @deprecated Presenter identity is not part of HDP record integrity verification. */
export class HdpPresenterMismatchError extends HdpError {
  constructor(expected: string, actual?: string) {
    super(
      actual === undefined
        ? `Token has no authenticated presenter; expected agent_id '${expected}'`
        : `Token presenter '${actual}' does not match expected agent_id '${expected}'`,
      'PRESENTER_MISMATCH',
    )
  }
}

export class HdpMaxHopsExceededError extends HdpError {
  constructor(max: number) {
    super(`MAX_HOPS_EXCEEDED: Delegation chain exceeds max_hops limit of ${max}`, 'MAX_HOPS_EXCEEDED')
  }
}

export class HdpSchemaError extends HdpError {
  constructor(details: string) {
    super(`SCHEMA_INVALID: Token schema validation failed: ${details}`, 'SCHEMA_INVALID')
  }
}

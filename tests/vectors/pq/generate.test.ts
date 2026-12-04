// SPDX-License-Identifier: Apache-2.0
import { fileURLToPath } from 'node:url'
import { describe, expect, it, vi } from 'vitest'
import { writeGeneratedArtifacts } from './generator.js'

const ISSUED_AT = Date.parse('2026-12-04T12:00:00.000Z')
const enabled = process.env.REGEN_PQ_VECTORS === '1'

describe.skipIf(!enabled)('post-quantum vector generator', () => {
  it('writes fixed token vectors and Section 8.1 sizes', async () => {
    vi.useFakeTimers()
    try {
      vi.setSystemTime(ISSUED_AT)
      const outputDirectory = fileURLToPath(new URL('.', import.meta.url))
      const generated = await writeGeneratedArtifacts(outputDirectory)
      expect(generated.cases).toHaveLength(27)
      expect(generated.sizes).toHaveLength(12)
    } finally {
      vi.useRealTimers()
    }
  })
})

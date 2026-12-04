import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['src/cli.ts', 'src/hdp.ts'],
  format: ['esm'],
  splitting: false,
  noExternal: ['@helixar_ai/hdp'],
  banner: {
    js: '#!/usr/bin/env node',
  },
})

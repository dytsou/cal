// Build settings for cf, which uses Wrangler as its bundler.
import { defineWranglerConfig } from 'wrangler/experimental-config';

export default defineWranglerConfig({
  assetsDirectory: './dist',
  types: { generate: false },
});

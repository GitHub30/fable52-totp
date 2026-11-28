// Deployment configuration. Both values are public (they are not secrets).
export const CONFIG = {
  // Google Identity Services OAuth client ID (Web application).
  // Authorised JavaScript origin must include the site origin, e.g. https://github30.github.io
  // Leave empty to disable sign-in / cloud sync.
  googleClientId: '',
  // Cloudflare Worker that stores the encrypted vault. See worker/README.md
  syncUrl: 'https://fable52-totp-sync.6u.workers.dev',
};

// Deployment configuration. Both values are public (they are not secrets).
export const CONFIG = {
  // Google Identity Services OAuth client ID (Web application).
  // Authorised JavaScript origin must include the site origin: https://fable52-totp.6u.workers.dev
  // Leave empty to disable sign-in / cloud sync.
  googleClientId: '628607829305-mpfbcebopge028s31t4ui4666r43d8p2.apps.googleusercontent.com',
  // Sync API, served by the same Cloudflare Worker as the app. See worker/README.md
  syncUrl: '/api',
};

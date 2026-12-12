# Alexanders App

This repository contains the existing authenticated React application. It
continues to use the existing FastAPI API; backend and MongoDB Atlas code are
not part of this project.

## Production domains

- Application: `https://app.alexanders.life`
- API: set `REACT_APP_BACKEND_URL=https://api.alexanders.life` in the
  production build environment.
- `REACT_APP_SITE_URL` controls SEO canonical URLs and defaults to
  `https://alexanders.life`. Review this before changing it: the app source
  retains public marketing routes and SEO prerendering.

Google sign-in constructs its redirect from `window.location.origin` and
returns to `/dashboard`. Deploy this app at `app.alexanders.life`; review the
external OAuth redirect allow-list separately before deployment.

## Build and deployment

The package uses Create React App through CRACO. Install dependencies with the
package manager specified in `package.json` (Yarn), then run:

```sh
yarn build
```

The build script runs the public-route prerenderer and writes static output to
`build/`. Serve that output from a document root dedicated to
`app.alexanders.life`; do not deploy it over the standalone marketing
document root. `public/.htaccess` serves existing files/directories and falls
back to the app's `index.html` for client-side routes.

No environment file is included. Supply production environment variables
through the approved build/deployment environment; do not commit credentials
or `.env` files.

## Configuration to review separately

- The backend must allow both `https://app.alexanders.life` and
  `https://alexanders.life` as CORS origins, with credentials enabled for
  authenticated app requests.
- Confirm the OAuth provider accepts the app-subdomain callback.
- Confirm that app and marketing document roots are separate.

The original frontend did not include a package lockfile. No lockfile was
generated for this prepared copy.

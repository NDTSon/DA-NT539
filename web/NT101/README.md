# NT101 FIDO2 Security Demo

NT101 is the Next.js passkey/WebAuthn demo used as a separate web application in the network lab. It includes user and admin views, registration/login flows, and a FIDO2 inspector for examining the lab's authentication challenges.

## Run locally

```powershell
npm ci
npm run dev
```

Open `http://localhost:3005`. The application uses local lab data; do not enter real credentials or deploy it as a production identity service.

## Containerlab

The lab builds this app with `Dockerfile.containerlab`, serves it on port `3005` inside the topology, and persists its local data through the `data` directory mount. The root [project README](../../README.md) documents the full Containerlab and TLS setup.

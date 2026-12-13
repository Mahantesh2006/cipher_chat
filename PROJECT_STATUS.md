# Project Status

Last updated: 13 December 2026

The app and backend are complete and tested on emulators. They are not deployed yet.

## Latest change: Attack Lab dashboard
- **It did not open in a browser.** The security rules required a JWT for the page whose login form issues the JWT, so it returned 401. The page now opens without a token. All attack endpoints still require one.
- **Its results were fixed text.** They now come from the recipient app's delivery receipts, or from a real signature check for a key swap. See [README.md](README.md#live-attack-lab-staging-only).
- **Production isolation is stricter.** `prod` now wins even if `attack-lab` is enabled by mistake.

## Test results
| Check | Result |
|---|---|
| Backend tests, 13 December 2026 | 34 of 34 passed |
| Android unit tests | 11 of 11 passed before the dashboard change; not rerun, because no Android code changed |
| Dashboard in headless Chrome, with two emulators, PostgreSQL and Redis | Replay, tampering and key swap reported as rejected; closed app reported as inconclusive |
| Server started with both `prod` and `attack-lab` | All 8 Attack Lab addresses returned 401 without a token and 404 with one |

## Not tested
- Two physical phones on different networks
- Scanning a QR code with a real camera
- Deployment on Render
- Cloudflare R2 file storage
- The production Docker image with the latest changes (the built JAR was tested instead)
- A first message sent to a user after a key swap started from the dashboard (tested earlier through the API)

## Known limits
- Any account on the staging server can run attacks and read stored ciphertext. Use test accounts only.
- Attack results are kept in memory. If the server restarts while a tampered message is waiting for its recipient, that message stays altered.
- Security limits are listed in [THREAT_MODEL.md](THREAT_MODEL.md).

## Next steps
1. Deploy `render.yaml`, and `render.staging.yaml` if you want the Attack Lab online.
2. Set `chatapp.baseUrl`, rebuild the app, and follow [TWO_PHONE_TEST_CHECKLIST.md](TWO_PHONE_TEST_CHECKLIST.md).

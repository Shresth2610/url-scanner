# URL & Leak Scanner — Demo (Server + Frontend)

This is a minimal demo that scans a single target page (server-side), extracts external URLs and defensively flags suspected secret-like strings while masking them. **Use only for domains you own or have explicit written permission to test.**

## Quick start

1. Ensure Node.js (v16+) and npm are installed.
2. Extract the zip and run:
   ```bash
   cd url-leak-scanner
   npm install
   npm start
   ```
3. Open http://localhost:3000/ in your browser.
4. Enter the target URL (include http/https), type the domain to confirm, provide consent text, and click Scan.

## Notes
- The server enforces robots.txt checks and rate limits, and blocks a small blacklist.
- The secret-detection is heuristic and may have false positives/negatives.
- The server stores consent records in `consents.log` and never returns full secret values — only masked snippets and truncated fingerprints.

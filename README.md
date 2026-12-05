# CodeCity — Git Forensics

Zero-install web app: paste a public GitHub repo URL and explore it as a 3D city.

- **Districts** = folders, **buildings** = files (treemap layout)
- **Height** = estimated LOC or churn; **color** = hotspot (churn × size), churn, age, or bus factor
- **Arcs** = temporal coupling (files that change together)
- Click a building for authors, bus factor, recent commits, co-changed files; 2D top-down mode
- Runs fully in the browser via the GitHub REST API — no backend, no build step

Without a token the anonymous API limit (60 req/h) allows ~40 commits per analysis; add a
GitHub token (no scopes needed) to analyse up to 300. Results are cached in localStorage for 24h.
Deep-link: `index.html#owner/repo:subfolder`.

## Deploy (free)
Settings → Pages → Deploy from branch → `main` / root.

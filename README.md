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

## Bug-risk prediction (ML, validated)
`risk.js` trains an L2-regularised logistic regression in the browser on 8 process metrics
(churn, size, lines changed, authors, minor-author share, co-change degree, past fixes, recency).
Bug-fix commits are labelled by keyword. Validation is a **forward time split**: train on the first
50% of history → predict fixes in 50–75%; then test on the newest 25%, which the model never saw.
The panel reports ROC-AUC and precision@10 against a churn-only baseline and random guessing,
plus the learned feature weights.

## History replay
The timeline slider / ▶ button replays the sampled commits: files appear when they are added,
and glow by how recently they changed ("heat trail").

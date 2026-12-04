<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 12 - Showcase

> **Status:** Template / to be completed after 84N v1 is functional.  
> **Purpose:** A presentation-ready document for fairs, showcases, demos, sponsors, partners, and technical audiences.

---

## 1. One-Line Pitch

_84N is a fast, portable, Linux Docker-first security operations framework that unifies capability execution, live analysis, and reporting in a lightweight Rust + Vite/React platform._

## 2. Problem

Describe the operational pain:
- Fragmented tools and workflows
- Heavy or slow interfaces
- Poor portability across environments
- Lost execution context and reports
- Inconsistent output parsing

## 3. Solution

Describe how 84N solves it:
- Unified phase/capability/operation model
- Argv-only safe execution engine
- Live logs and structured parsed output
- Persistent reports/artifacts
- Docker-first Linux portability

## 4. Key Features (Post-v1 fill)

- [ ] 11 phases / 241 capabilities
- [ ] Live execution streaming
- [ ] Raw/findings/assets output
- [ ] Report save/export
- [ ] Dark/light operator UI
- [ ] Tool/provider diagnostics
- [ ] Docker one-command startup

## 5. Architecture Snapshot

Include final diagram:
- Vite/React UI
- Rust/Axum API + WS
- SQLite + artifacts
- Tool runtime in Docker

## 6. Live Demo Script

1. Start 84N: `docker compose up --build -d`
2. Open `http://localhost:8411`
3. Select capability and operation
4. Run with sample authorized target
5. Show live logs
6. Show raw/findings/assets
7. Save report
8. Show persistence after restart

## 7. Security & Responsibility

- Authorized testing only
- Linux trusted-host deployment model
- Auditability and evidence preservation

## 8. Roadmap

- v1: functional parity and stable Docker workflow
- v1.x: UX/performance/report enhancements
- v2: advanced workflows/integrations as approved

## 9. Ask (Sponsors/Partners)

Define what support is needed:
- Infrastructure/tooling support
- Security research collaboration
- Funding for development/testing
- Pilot environments/labs

## 10. Media & Proof

Add after v1:
- screenshots/gifs
- benchmark numbers
- test results
- release tag and changelog
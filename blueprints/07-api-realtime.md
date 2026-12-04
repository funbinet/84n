<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 07 - API & Realtime

## 1. API Principles

- JSON over HTTP for commands/queries.
- WebSocket for live run events.
- Versioned base path: `/api/v1`.
- Consistent error envelope.
- Local-first; optional bearer token.

## 2. REST Endpoints

### System
| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz` | liveness |
| GET | `/readyz` | readiness |
| GET | `/api/v1/system/info` | version, catalog hash, counts |

### Catalog
| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/phases` | phases |
| GET | `/api/v1/capabilities` | list/filter capabilities |
| GET | `/api/v1/capabilities/:id` | capability detail |
| GET | `/api/v1/capabilities/:id/operations` | operations |

### Runs
| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/runs/plan` | dry-run plan |
| POST | `/api/v1/runs` | execute operation |
| GET | `/api/v1/runs` | list runs |
| GET | `/api/v1/runs/:id` | run detail |
| GET | `/api/v1/runs/:id/output` | raw + parsed output |
| POST | `/api/v1/runs/:id/cancel` | cancel |
| POST | `/api/v1/runs/:id/save-report` | save report |

### Reports
| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/reports` | list reports |
| GET | `/api/v1/reports/:id` | metadata |
| GET | `/api/v1/reports/:id/download?format=...` | download |
| DELETE | `/api/v1/reports/:id` | delete |

### Settings/Providers/Wordlists
| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/settings` | get settings |
| PATCH | `/api/v1/settings` | update settings |
| GET | `/api/v1/providers` | provider matrix |
| POST | `/api/v1/providers/probe` | probe tools |
| GET | `/api/v1/wordlists` | wordlist registry |

## 3. Error Envelope

```json
{
  "error": {
    "code": "INPUT_VALIDATION",
    "message": "missing required input: domain",
    "details": {"field":"domain"}
  }
}
```

## 4. WebSocket

Endpoint: `/api/v1/ws/runs/:id`

Events:
- `status`
- `stdout`
- `stderr`
- `progress`
- `parsed`
- `completed`
- `error`

Clients reconnect with exponential backoff and resume by fetching run output.

## 5. Auth

- Default local mode: no external auth required on trusted host.
- Optional `E84N_AUTH_TOKEN`: require `Authorization: Bearer <token>` for API and WS.
- Never expose unauthenticated instance publicly.
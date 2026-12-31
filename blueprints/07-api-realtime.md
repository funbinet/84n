<p align="center">
  <img src="84n-white.png" alt="84N" width="360" />
</p>

# 84N Blueprint 07 - API and Realtime

## Base

- REST base: `/api/v1`
- WebSocket: `/api/v1/ws/runs/{id}`
- Health: `/healthz`, `/readyz`

## Core Endpoints

| Method | Path | Purpose |
|:---|:---|:---|
| GET | `/system/info` | System/catalog info |
| GET | `/system/phase-availability` | Per-phase provider availability |
| GET | `/phases` | Phase list |
| GET | `/capabilities` | Capability summaries |
| GET | `/capabilities/{id}` | Capability detail |
| POST | `/runs/plan` | Build/validate execution plan |
| POST | `/runs` | Start run |
| GET | `/runs` | List runs |
| GET | `/runs/{id}` | Run detail |
| GET | `/runs/{id}/output` | Raw output |
| GET | `/runs/{id}/export?format=json|csv|md|txt` | Export run |
| POST | `/runs/{id}/save-report` | Save report |
| GET | `/reports` | List reports |
| GET | `/reports/{id}/content` | Read report content |
| PUT | `/reports/{id}/content` | Update report content |
| DELETE | `/reports/{id}` | Delete report |
| GET | `/providers` | Provider status list |
| POST | `/providers/probe` | Probe providers |
| POST | `/providers/install` | Install provider (best effort) |
| GET | `/credentials` | List stored credential metadata |
| PUT | `/credentials` | Save/update credential |
| GET | `/settings` | Get settings |
| PATCH | `/settings` | Update settings |

## Run Request

```json
{
  "capability_id": "recon.dns-mapping",
  "operation_index": 0,
  "inputs": {
    "domain": "example.com"
  }
}
```

## WebSocket Events

Events stream as JSON messages:

| Type | Fields |
|:---|:---|
| `status` | run status |
| `stdout` | line |
| `stderr` | line |
| `parsed` | parse stats |
| `completed` | exit/status/duration |
| `error` | message |

## Error Shape

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "missing required input: domain"
  }
}
```

## Notes

- Provider install is currently synchronous HTTP (may be long-running for some packages).
- Credentials are stored locally and returned in masked/metadata form by list endpoint.

## v2.0.0+ Addendum
See `blueprints/00-overview.md` and `blueprints/13-24` for the authoritative target architecture (multi-tenant dossier graph, orchestrator, egress/C2/AI, deployment, CI/DR). This file remains v1.5.0 baseline evidence.

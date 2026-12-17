# SentinelX Alert and Incident Intelligence

## Scope

This feature adds a deterministic, explainable intelligence layer. It does not add
an LLM, machine-learning dependency, third-party monitoring stack, or automated
remediation. The "agent" is a read-only investigation workflow built from explicit
rules and stored evidence.

## Components

- **Alert Manager:** evaluates CPU, memory, and per-volume disk thresholds; deduplicates
  active alerts by host and rule; tracks open, acknowledged, and resolved states.
- **Incident Analyzer:** groups active alerts by host and produces a probable-cause
  hypothesis, evidence list, and operator recommendations. A hypothesis is not proof.
- **Predictive Analyzer:** performs least-squares linear trend estimation for CPU,
  memory, and disk utilization. It requires at least four samples spanning 15 minutes,
  reports fit quality and confidence, and labels the output as an estimate.
- **Investigation Agent:** runs the same read-only analysis on demand and returns
  evidence and suggested checks. It cannot execute shell commands, restart services,
  delete files, or change host configuration.

## Initial thresholds

| Signal | Warning | Critical |
|---|---:|---:|
| CPU utilization | 80% | 90% |
| Memory utilization | 80% | 90% |
| Disk utilization per mount | 80% | 90% |

Thresholds are initial defaults. Per-host and per-group configuration is a follow-up.

## API

All routes below use the existing administrator session middleware.

- `GET /api/v1/admin/alerts?state=active&limit=100`
- `POST /api/v1/admin/alerts/{alert_id}/acknowledge`
- `POST /api/v1/admin/alerts/{alert_id}/resolve`
- `GET /api/v1/admin/incidents?state=active&limit=100`
- `GET /api/v1/admin/incidents/{incident_id}/investigation`
- `GET /api/v1/admin/predictions?host_id={host_id}`

## Operational notes

The feature creates new tables through the repository's existing SQLAlchemy
`create_all` bootstrap. This does not alter existing tables. Review schema creation
and database backup before deploying to a server with production data.

Predictions require enough historical samples. Missing, sparse, or irregular data
must not be presented as a confident forecast. A linear trend can be wrong when
workload patterns change; operators must validate the estimate before acting.

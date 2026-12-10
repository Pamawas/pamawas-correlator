# pamawas-correlator

**Deterministic Correlation Engine** — Groups raw events into incidents using the frozen `pamawas-correlation-v1` policy. No LLM involved.

[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go)](https://go.dev/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker)](https://docker.com/)

---

## Purpose

Reduces alert noise by correlating related events into single incidents. Runs **before** any LLM investigation. Target: 183 raw alerts → 2 correlated incidents.

## Alert lifecycle and shared-node correlation

The worker claims each event with `FOR UPDATE SKIP LOCKED` and matches its
Grafana fingerprint in the same environment. Events without a fingerprint use
normalized service and title. A firing event opens or extends that condition's
incident. A recovery event resolves that condition. A new firing can reopen
the condition during the configured flapping cooldown.

The worker records verified node associations in `incident_node_intervals`.
It reads cluster and node labels from the event when present. With
`PROMETHEUS_URL` configured, it can also query `kube_pod_info` for an exact
cluster, namespace, and pod or `node_uname_info` for an exact node exporter
at the firing time. A lookup with ambiguous scope leaves the node unresolved.

`incident_node_correlations` shows distinct incident pairs with overlapping
observations in the same environment, cluster, and node. Overlaps carry start
and end timestamps and the events that established each side. Both incidents
have independent firing and recovery states. The Investigator reads these
links as context for checking related telemetry.

Apply schema migration `003_incident_node_correlation.sql` before upgrading
the Correlator or Investigator. Node intervals start with the first verified
firing observation processed by the new Correlator.

```sql
SELECT related_incident_id, cluster, node, overlap_started_at, overlap_ended_at
FROM incident_node_correlations
WHERE incident_id = 'inc_...'
ORDER BY overlap_started_at DESC;
```

## Quick Start

```bash
# Docker
docker run -e DATABASE_URL="postgres://user:***@host:5432/db" \
  -p 8080:8080 ghcr.io/yoganovvaindra/pamawas-correlator:latest

# Local development
go run main.go

# Manual trigger
curl -X POST http://localhost:8080/trigger
```

## Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `DATABASE_URL` | PostgreSQL connection string | **Required** |
| `PROMETHEUS_URL` | Base URL for historical node topology lookups | Optional |
| `PORT` | HTTP server port | `8080` |
| `CORRELATION_TIME_WINDOW` | Grouping time window (e.g., 10m, 15m) | `10m` |
| `CORRELATION_INTERVAL` | Background worker interval | `1m` |
| `CORRELATOR_MODE` | Set to `manual` to disable background worker | `auto` |
| `LOG_LEVEL` | debug, info, warn, error | `info` |
| `ENVIRONMENT` | deployment, staging, production | `development` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Tempo OTLP gRPC endpoint | `tempo:4317` |

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/healthz` | GET | Health check with DB connectivity |
| `/ready` | GET | Readiness probe |
| `/trigger` | POST | Manually trigger correlation run |
| `/status` | GET | Current status and last run info |
| `/metrics` | GET | Prometheus metrics |

## Database Schema (v1)

```sql
-- Events (written by pamawas-ingest)
CREATE TABLE events (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    source_event_id TEXT,
    fingerprint TEXT,
    type TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    service TEXT,
    environment TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('debug','info','warning','high','critical')),
    title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('firing','resolved','informational')),
    labels JSONB NOT NULL DEFAULT '{}'::jsonb,
    raw_payload JSONB,
    schema_version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, source_event_id)
);

-- Incidents (written by correlator)
CREATE TABLE incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open','investigating','resolved','suppressed')),
    started_at TIMESTAMPTZ NOT NULL,
    last_event_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ,
    severity TEXT NOT NULL CHECK (severity IN ('debug','info','warning','high','critical')),
    environment TEXT NOT NULL,
    affected_services TEXT[] NOT NULL DEFAULT '{}',
    correlation_policy TEXT NOT NULL,
    correlation_version INTEGER NOT NULL CHECK (correlation_version > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((status = 'resolved') = (resolved_at IS NOT NULL)),
    CHECK (last_event_at >= started_at)
);

-- Links (with correlation reason and policy version)
CREATE TABLE incident_events (
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_id TEXT NOT NULL REFERENCES events(id) ON DELETE RESTRICT,
    correlation_reason TEXT NOT NULL,
    policy_version INTEGER NOT NULL CHECK (policy_version > 0),
    attached_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (incident_id, event_id),
    UNIQUE (event_id, policy_version)
);

-- Investigation dispatch outbox (inserted in same transaction)
CREATE TABLE investigation_outbox (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    contract_version INTEGER NOT NULL CHECK (contract_version > 0),
    request_key_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('pending','leased','delivered','retryable','failed_terminal')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    lease_expires_at TIMESTAMPTZ,
    next_attempt_at TIMESTAMPTZ,
    safe_error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

## Observability

| Feature | Endpoint |
|---------|----------|
| Prometheus Metrics | `/metrics` — `CorrelationCyclesTotal`, `EventsProcessedTotal`, `IncidentsCreatedTotal`, `CycleDuration` |
| JSON Logging | stdout — trace_id, span_id, service, method, path, status_code, duration_ms |
| OpenTelemetry | OTLP gRPC → Tempo:4317 |

## Building

```bash
docker build -t pamawas-correlator .
go build -o pamawas-correlator main.go
```

## Testing

```bash
# Unit tests
go test ./service -v

# With race detector
go test -race ./service

# All packages
go test ./... -count=1
```

## Related

- **Root README**: [../README.md](../README.md)
- **Ingest**: [../pamawas-ingest/README.md](../pamawas-ingest/README.md)
- **Investigator**: [../pamawas-investigator/README.md](../pamawas-investigator/README.md)
- **Database Schema**: [../pamawas-schema/README.md](../pamawas-schema/README.md)
- **Normative contract**: [../docs/system-design/domain-data-model.md](../docs/system-design/domain-data-model.md)
- **Decision log**: [../docs/system-design/decision-log-v1.md](../docs/system-design/decision-log-v1.md)

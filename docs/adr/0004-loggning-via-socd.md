# 4. Logging and monitoring via socd

Status: decided

## Context

After a ransomware attack you must be able to see whether the attacker is trying to come back. Claes has a separate project, socd, for logging and monitoring.

## Decision

All components (conductor, host agent and services) log in a structured way from the start and send the logs to socd. socd is deployed as a service in phase 3. Until then the logs are buffered on the host.

## Consequences

socd ([clbi/ProxmoxSoc](https://github.com/clbi/ProxmoxSoc)) receives syslog over TLS with client certificates. The exporter in `internal/logging` therefore sends RFC 5424 messages with octet counting to port 6514, buffers on disk until socd answers and keeps the connection open. How socd is deployed and connected is described in ADR 0009.

## Replaced assumption

Before socd's interface was known we assumed OTLP/HTTP (`POST /v1/logs`). It was replaced by syslog over TLS in December 2026.

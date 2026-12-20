# NetSentry

Network Threat Detection, Monitoring and Incident Response Platform.

NetSentry is a defensive security platform designed to ingest network
telemetry, normalize security events, identify suspicious activity,
correlate related events and support structured incident investigation.

## Core Capabilities

- Zeek and Suricata telemetry ingestion.
- Normalized network security event models.
- Configurable detection rules.
- Security event correlation.
- Risk assessment and incident management.
- Evidence preservation and audit trails.
- REST API and command-line administration.
- PostgreSQL persistence.
- Reproducible deployment.

## Architecture

NetSentry follows a modular monolith architecture with clear separation
between domain logic, ingestion, detection, persistence and interfaces.

## Technology

- Python 3.15+
- FastAPI
- Pydantic
- SQLAlchemy
- PostgreSQL
- Redis
- Pytest
- Docker

## Development

Create and activate a virtual environment:

```powershell
py -3.15 -m venv .venv
.\.venv\Scripts\Activate.ps1
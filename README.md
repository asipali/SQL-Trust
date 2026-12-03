# SQL-TRUST — SQL Server Cyber Recovery & Forensic Intelligence Platform

**Protect · Detect · Investigate · Recover**

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?logo=typescript&logoColor=white)
![Microsoft SQL Server](https://img.shields.io/badge/SQL%20Server-2019%20%2F%202022%20%2F%20Express-CC2927?logo=microsoftsqlserver&logoColor=white)
![SeaweedFS](https://img.shields.io/badge/Storage-SeaweedFS%20S3%20WORM-2E7D32)
![Docker](https://img.shields.io/badge/Sandbox-Docker%20Isolated-2496ED?logo=docker&logoColor=white)

SQL-TRUST is an enterprise-oriented SQL Server cyber recovery, security monitoring, and digital forensics control plane. It unifies immutable backup orchestration, SQL Server telemetry ingestion, schema and privilege drift analysis, explainable recovery point trust scoring, isolated clean-room restore validation, and incident response case management into a single verifiable platform.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Core Objectives](#core-objectives)
- [System Architecture](#system-architecture)
- [Core Modules](#core-modules)
- [End-to-End Workflow](#end-to-end-workflow)
- [Security Engineering & Trust Mechanisms](#security-engineering--trust-mechanisms)
- [Technology Stack](#technology-stack)
- [Application Screenshots](#application-screenshots)
- [Project Setup & Installation](#project-setup--installation)
- [Testing & Validation](#testing--validation)
- [Repository Structure](#repository-structure)
- [Project Team](#project-team)
- [Future Scope](#future-scope)
- [Responsible Use](#responsible-use)
- [License](#license)

---

## Project Overview

Modern ransomware and insider-threat campaigns against relational database infrastructure routinely target backup repositories, disable audit logging, establish rogue privileged principals, and plant persistence triggers or encrypted stored procedures prior to data destruction.

Traditional backup and recovery tooling focuses primarily on availability—checking whether a `.bak` or `.trn` file exists and can be restored—rather than whether the backup is **forensically clean**, **cryptographically intact**, and **free of attacker-introduced backdoors**. Restoring a compromised backup directly into production risks reintroducing persistence mechanisms, corrupting downstream applications, and destroying forensic evidence.

SQL-TRUST addresses this gap by combining:

1. **Immutable Backup Governance:** Enforcing `RESTORE VERIFYONLY WITH CHECKSUM`, chunked SHA-256 verification, and S3 Object Lock (`COMPLIANCE` mode) storage in SeaweedFS.
2. **Continuous Telemetry & Forensics:** Correlating SQL Server Audit (`.sqlaudit`) and Extended Events (`.xel`) streams with read-only catalog baselines to detect schema, principal, and configuration drift.
3. **Explainable Recovery Assurance:** Separating physical restore eligibility from cyber trust confidence—refusing to assign high confidence when telemetry gaps or unobservable encrypted objects exist.
4. **Isolated Clean-Room Validation:** Staging backups using read-only S3 credentials into ephemeral, network-isolated Docker SQL Server sandboxes to execute `DBCC CHECKDB` and post-restore forensic verification before production promotion.

---

## Core Objectives

- **Secure Database Backup Management:** Automate SQL Server database discovery, recovery model validation, Full/Differential/Transaction Log backup execution, and immutable WORM storage archival.
- **Continuous Security Monitoring:** Ingest, deduplicate, and normalize SQL Server Audit and Extended Events telemetry against explainable detection rules mapped to MITRE ATT&CK.
- **Database Forensic Analysis:** Capture deterministic catalog baselines and detect structural mutations, privilege escalations, and configuration drift across database states.
- **Cyber Trust Assessment of Recovery Points:** Model Log Sequence Number (LSN) chain continuity and score candidate recovery points using multi-source security intelligence and strict epistemological guardrails.
- **Isolated Restore Validation:** Orchestrate deterministic, 17-state sandboxed database restores inside air-gapped Docker containers with automated `DBCC CHECKDB` consistency checks and baseline comparisons.
- **Incident Investigation & Evidence Preservation:** Centralize DFIR case workflows, Separation of Duties (SoD) response plans, chronological timelines, and Ed25519-signed canonical dossiers.

---

## System Architecture

SQL-TRUST is structured as a decoupled control plane with a React/TypeScript frontend, a FastAPI REST backend, a Microsoft SQL Server (or SQLite fallback for local development/testing) control database, SeaweedFS S3-compatible object storage, and ephemeral Docker recovery sandboxes.

```mermaid
flowchart TB
    subgraph Client["Presentation Layer"]
        UI["React 18 + TypeScript + Vite SPA<br/>RBAC-Aware Navigation & Dashboards"]
    end

    subgraph ControlPlane["FastAPI Control Plane (backend/)"]
        API["REST API v1 (/api/v1/*)"]
        Auth["Authentication & RBAC Service<br/>PBKDF2-HMAC-SHA256 & HMAC Tokens"]
        M1["Module 1: Backup Engine"]
        M2["Module 2: Security Monitoring<br/>Audit/XE Collectors & Rule Engine"]
        M3["Module 3: Forensics Engine<br/>Baselines & Drift Analyzers"]
        M4["Module 4: Recovery Intelligence<br/>LSN Chain, Trust & Eligibility"]
        M5["Module 5: Restore Orchestrator<br/>17-State FSM, Staging & DBCC"]
        M6["Module 6: Investigation Orchestrator<br/>Cases, Playbooks & Dossiers"]
    end

    subgraph DataInfra["Storage, Telemetry & Isolation Infrastructure"]
        ControlDB[("Control Database<br/>SQLTrust_Control (SQL Server / SQLite)")]
        TargetSQL[("Target SQL Server<br/>sys.databases, .sqlaudit, .xel")]
        SeaweedFS[("SeaweedFS S3 Vault<br/>Object Lock WORM (COMPLIANCE)")]
        Sandbox["Isolated Docker Sandbox<br/>Ephemeral SQL Server (--internal network)"]
        Keys["Ed25519 Keystore &<br/>Signed Evidence Manifests"]
    end

    UI -->|HTTPS / JSON| API
    API --> Auth
    API --> M1 & M2 & M3 & M4 & M5 & M6

    M1 & M2 & M3 & M4 & M5 & M6 --> ControlDB
    M1 -->|BACKUP / VERIFYONLY| TargetSQL
    M2 -->|Read .sqlaudit & .xel| TargetSQL
    M3 -->|Read-Only Catalog Inspection| TargetSQL

    M1 -->|Write Payload & Manifest| SeaweedFS
    M2 -->|Archive Evidence Bundles| SeaweedFS
    M3 -->|Archive Baseline Evidence| SeaweedFS
    M6 -->|Archive Closure Dossiers| SeaweedFS

    M5 -->|Read-Only S3 Pull| SeaweedFS
    M5 -->|Provision, Restore & DBCC CHECKDB| Sandbox
    M2 & M5 & M6 -->|Sign & Verify| Keys
```

---

## Core Modules

All six platform modules are implemented across the FastAPI backend (`backend/api/v1/`, `backend/services/`, `backend/models/`) and exposed through the React frontend views (`frontend/src/components/views/`).

### 1. Backup Manager (Module 1)

- **Purpose:** Orchestrates SQL Server database discovery, immutable backup creation, integrity verification, and WORM vault archival.
- **Main Functionality:** Discovers live instances via `sys.databases` while isolating system databases (`master`, `model`, `msdb`, `tempdb`); executes `FULL`, `DIFFERENTIAL`, and `TRANSACTION LOG` backups; enforces `FULL` or `BULK_LOGGED` recovery models prior to log backups.
- **Technical Mechanisms:** Performs two-stage verification using SQL Server `RESTORE VERIFYONLY WITH CHECKSUM` followed by chunked 1 MB streaming SHA-256 hashing. Generates canonical JSON manifests containing complete LSN chains (`FirstLSN`, `LastLSN`, `CheckpointLSN`, `DatabaseBackupLSN`) and uploads payloads to SeaweedFS S3 with Object Lock enabled.
- **Inputs & Outputs:** Consumes target database connection parameters and backup type; outputs verified `.bak`/`.trn` objects in SeaweedFS, signed JSON manifests, and `BackupRecord` / `BackupOperationLog` database entries.
- **Cross-Module Integration:** Feeds backup metadata and LSN chains to Module 4 for recovery point discovery and supplies verified artifacts to Module 5 for sandbox staging.

### 2. Security Monitoring Engine (Module 2)

- **Purpose:** Continuously ingests, normalizes, and evaluates SQL Server security telemetry to detect active threats and audit tampering.
- **Main Functionality:** Reads SQL Server Audit (`.sqlaudit`) and Extended Events (`.xel`) target files incrementally; normalizes heterogeneous records into a unified `SecurityEvent` schema; evaluates events against 10 built-in detection rules mapped to MITRE ATT&CK techniques; manages alert triage (`NEW`, `ACKNOWLEDGED`, `RESOLVED`, `FALSE_POSITIVE`).
- **Technical Mechanisms:** Uses deterministic SHA-256 event fingerprinting and `CollectorCheckpoint` tracking to prevent duplicate ingestion across file rollovers. Archives raw telemetry files into SeaweedFS Object Lock with Ed25519 digital signatures (`ManifestSigner`).
- **Built-in Detection Rules (`RULE-001` to `RULE-010`):** Covers failed login spikes, new privileged logins, server/database role escalations (`sysadmin`, `db_owner`, `db_securityadmin`), high-impact permissions (`CONTROL SERVER`, `ALTER ANY LOGIN`), principal deletions, suspicious DDL (`DROP`, `TRUNCATE`), audit tampering, Extended Events interruption, and telemetry heartbeat gaps.
- **Inputs & Outputs:** Consumes `.sqlaudit` and `.xel` files; outputs normalized `SecurityEvent` records, `SecurityAlert` objects, `EvidenceArchive` bundles, and monitoring health telemetry.
- **Cross-Module Integration:** Supplies threat alerts and telemetry health status to Module 3 for timeline correlation, Module 4 for cyber trust scoring, and Module 6 for automated incident intake.

### 3. Database Forensics Engine (Module 3)

- **Purpose:** Captures deterministic read-only database catalog baselines and identifies unauthorized post-incident mutations.
- **Main Functionality:** Extracts tables, views, stored procedures, functions, triggers, columns, data types, database principals, role memberships, granular permissions, and database configuration options into `ForensicBaseline` snapshots; compares live or restored states against golden baselines.
- **Technical Mechanisms:** Combines three specialized analyzers:
  - **Schema Diff Engine:** Flags `OBJECT_CREATED`, `OBJECT_DROPPED`, `OBJECT_MODIFIED`, and detects objects created `WITH ENCRYPTION` as unobservable security risks.
  - **Principal & Privilege Analyzer:** Flags `USER_ADDED`, `USER_REMOVED`, and marks `ROLE_ESCALATION` (such as `db_owner` or `db_securityadmin`) as `CRITICAL`.
  - **Configuration Drift Analyzer:** Audits changes in `AUTO_CLOSE`, `TRUSTWORTHY`, `PAGE_VERIFY`, and `RECOVERY_MODEL`.
- **Inputs & Outputs:** Consumes SQL Server catalog metadata and baseline references; outputs `ForensicInvestigation` records, categorized `ForensicFinding` items, and correlated incident timelines.
- **Cross-Module Integration:** Correlates findings with Module 2 events, feeds privilege/schema drift indicators into Module 4 trust assessments, and provides golden baselines to Module 5 for post-restore validation.

### 4. Cyber Recovery & State Reconstruction (Module 4)

- **Purpose:** Discovers candidate recovery points, validates backup chain continuity, and produces explainable cyber trust rankings.
- **Main Functionality:** Catalogues candidate recovery points across Full, Differential, and Transaction Log backups; constructs and validates `Full -> [Differential] -> Log` LSN chains; evaluates each point's cyber trust classification and technical restore readiness; ranks recovery candidates.
- **Technical Mechanisms:**
  - **Chain Continuity Analyzer:** Detects broken LSN chains, missing intermediate transaction logs, and recovery fork mismatches.
  - **Explainable Trust Engine:** Classifies candidates into `HIGH_CONFIDENCE`, `MEDIUM_CONFIDENCE`, `LOW_CONFIDENCE`, or `UNASSESSED` based on correlated Module 2 alerts and Module 3 findings. Enforces epistemological guardrails: telemetry heartbeat drops or unobservable encrypted objects suppress numeric confidence scoring and force `UNASSESSED`.
  - **Eligibility & Ranking Engines:** Separates 5-rule technical restore eligibility from cyber trust confidence, then ranks candidates by balancing trust confidence (65%) and RPO freshness (35%).
- **Inputs & Outputs:** Consumes Module 1 manifests, Module 2 telemetry, and Module 3 findings; outputs `RecoveryPoint`, `RecoveryChain`, `RecoveryAssessment`, `RecoveryEligibility`, and `RecoveryRecommendation` records.
- **Cross-Module Integration:** Provides approved, ranked recovery recommendations as the entry point for Module 5 sandboxed restore jobs.

### 5. Restore & Cyber Recovery Validation (Module 5)

- **Purpose:** Deterministically stages, restores, and validates candidate backups inside air-gapped SQL Server containers before production recovery.
- **Main Functionality:** Orchestrates recovery jobs through a 17-state finite state machine (`RecoveryJobService`); pulls backup chains from SeaweedFS using read-only credentials; provisions isolated Docker SQL Server sandboxes; executes `RESTORE DATABASE ... WITH NORECOVERY` chains; runs `DBCC CHECKDB` and post-restore forensic baseline comparisons.
- **Technical Mechanisms:** Enforces non-reversible state transitions across 17 states (`REQUESTED` through `CLEANED`), multi-layer path traversal containment (`PathTraversalAttackError`), streaming SHA-256 hash verification against expected manifests, ephemeral 32-character in-memory `sa` passwords, loopback-only port binding, and strict prohibition of `DBCC` repair operations. Determines a 4-tier validation outcome (`VALIDATED`, `FAILED`, `INCONCLUSIVE`, `REQUIRES_INVESTIGATION`) and issues Ed25519-signed recovery reports.
- **Inputs & Outputs:** Consumes approved recovery recommendations and SeaweedFS backup artifacts; outputs `RecoveryJob`, `RecoverySandbox`, `RecoveryValidation`, `RecoveryFinding`, and signed `RecoveryFinalReport` certificates.
- **Cross-Module Integration:** Consumes Module 1 backups, Module 3 baselines, and Module 4 recommendations, and links validation proofs into Module 6 investigation cases.

### 6. Cyber Investigation & Incident Response Orchestration (Module 6)

- **Purpose:** Coordinates end-to-end DFIR case management, containment playbooks, Separation of Duties approvals, and formal incident reporting.
- **Main Functionality:** Manages the case lifecycle (`New`, `Triage`, `Scoping`, `Containment`, `Eradication`, `Recovery Validation`, `Closure`, `Archived`); performs automated incident intake from Modules 2, 3, and 4 with MITRE ATT&CK mapping; tracks workflow phase gates, response tasks, and analyst collaboration notes; generates dual-format (JSON and Markdown) closure dossiers.
- **Technical Mechanisms:** Enforces role-based task assignments and Separation of Duties (SoD) approval gates on response plans (`INCIDENT_APPROVER`); maintains append-only `CaseAuditLog` trails; signs closure manifests with Ed25519 and archives final dossiers to SeaweedFS WORM storage.
- **Inputs & Outputs:** Consumes alerts, forensic drift findings, and recovery validation proofs; outputs `InvestigationCase`, `CaseEvidenceLink`, `InvestigationWorkflow`, `IncidentResponsePlan`, and signed closure dossiers.
- **Cross-Module Integration:** Aggregates evidence and audit trails across Modules 1 through 5 into a unified response record.

---

## End-to-End Workflow

SQL-TRUST enforces explicit authorization, cryptographic verification, and validation gates before any recovery point is promoted or an incident is closed.

```mermaid
flowchart LR
    A["1. Database Discovery<br/>(sys.databases)"] --> B["2. Backup Creation<br/>(Full / Diff / Log)"]
    B --> C["3. Integrity Verification<br/>(VERIFYONLY + SHA-256 + WORM)"]
    C --> D["4. Security Telemetry<br/>(.sqlaudit & .xel Ingestion)"]
    D --> E["5. Forensic Analysis<br/>(Baseline & Drift Diff)"]
    E --> F["6. Recovery Assessment<br/>(LSN Chain & Trust Score)"]
    F --> G{"7. Administrative<br/>Approval Gate (SoD)"}
    G -->|Approved| H["8. Isolated Sandbox Restore<br/>(Air-Gapped Docker)"]
    H --> I["9. DBCC CHECKDB &<br/>Baseline Validation"]
    I --> J["10. Evidence Preservation<br/>(Ed25519 + S3 Object Lock)"]
    J --> K["11. Incident Reporting<br/>(Canonical Dossier)"]
```

### Authorization & Validation Gates

- **RBAC & Separation of Duties (SoD):** Backup execution, forensic investigation, and recovery approval are separated across distinct roles (`SECURITY_ADMIN`, `INVESTIGATION_ANALYST`, `SENIOR_ANALYST`, `INCIDENT_APPROVER`, `INCIDENT_REVIEWER`, `AUDITOR`, `READ_ONLY_REVIEWER`).
- **Epistemological Trust Gate:** Candidate recovery points with missing telemetry or encrypted/unobservable objects are forced to `UNASSESSED` rather than receiving inflated confidence scores.
- **Physical vs. Cyber Separation:** A backup must pass both 5-rule technical eligibility checks and cyber trust evaluation before sandbox restoration is recommended.
- **Clean-Room Validation Gate:** Restores occur inside network-isolated Docker containers with `DBCC CHECKDB` verification and post-restore forensic inspection prior to issuing a signed validation certificate.

---

## Security Engineering & Trust Mechanisms

| Mechanism | Implementation Details | Security & Recovery Assurance Contribution |
|---|---|---|
| **SHA-256 Streaming Integrity** | Chunked 1 MB SHA-256 hashing during backup archival and Module 5 staging (`staging_service.py`) | Detects silent bit-rot or payload tampering between backup creation and restore staging |
| **Ed25519 Digital Signatures** | Asymmetric signing via `ManifestSigner` (`signer.py`), `RecoveryReportingService`, and `DossierService` | Provides tamper-evident proof of origin for evidence archives, validation reports, and case dossiers |
| **SeaweedFS S3 Object Lock** | Dedicated locked bucket (`sqltrust-backups-locked`) with `COMPLIANCE` retention mode (`seaweedfs.py`) | Prevents deletion or overwriting of backups and forensic evidence, even by administrative processes |
| **Read-Only S3 Credentials** | `sqltrust-recovery-reader` identity in `deployment/seaweedfs-s3.json` limited to `Read` and `List` | Ensures the restore staging engine cannot mutate, overwrite, or delete stored backup objects |
| **Path-Containment Safeguards** | Realpath resolution and traversal checks raising `PathTraversalAttackError` in `staging_service.py` | Blocks directory traversal attacks when staging S3 object keys to local disk |
| **Docker Network Isolation** | Dedicated internal Docker networks, separate data/log volumes, read-only backup mounts, and loopback-only ports | Prevents lateral movement or malware propagation from potentially compromised database images |
| **Ephemeral Sandbox Credentials** | 32-character random `sa` passwords generated in memory (`_ACTIVE_EPHEMERAL_PASSWORDS`) and never persisted | Eliminates static or hardcoded database credentials for temporary recovery containers |
| **SQL Server Audit & Extended Events** | Incremental `.sqlaudit` and `.xel` ingestion with SHA-256 event deduplication | Captures privilege escalations, DDL tampering, and audit disablement attempts |
| **Role-Based Access Control (RBAC)** | 7 canonical roles enforced via PBKDF2-HMAC-SHA256 passwords, signed HMAC tokens, and `AuthAuditLog` | Enforces least privilege, last-admin demotion protection, and auditable access control |
| **17-State Restore FSM & No-Repair Rule** | Non-reversible state machine (`state_machine.py`) and strict prohibition of `DBCC` repair flags | Prevents unearned state jumps during restore execution and preserves forensic integrity |

---

## Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| **Frontend** | React 18, TypeScript, Vite, Tailwind CSS, Lucide React, Axios, Framer Motion | Single-page control plane UI, RBAC persona switching, and telemetry visualization |
| **Backend** | Python 3.12+, FastAPI, Uvicorn, SQLAlchemy 2.0, Pydantic v2, pyodbc | REST API v1, authentication, orchestration engines, and SQL Server connectivity |
| **Database** | Microsoft SQL Server (2019 / 2022 / Express) + ODBC Driver 18 | Protected database targets, `SQLTrust_Control` metadata store, and SQLite test fallback |
| **Storage** | SeaweedFS (S3 API, Object Lock WORM), Boto3 | Immutable backup payloads, manifests, forensic evidence bundles, and closure dossiers |
| **Containerization** | Docker & Docker Compose | SeaweedFS local infrastructure and ephemeral network-isolated SQL Server recovery sandboxes |
| **Cryptography** | `cryptography` (Ed25519), `hashlib` (SHA-256, PBKDF2-HMAC-SHA256) | Streaming payload verification, password hashing, session signing, and report certificates |
| **Testing** | Pytest, HTTPX | Automated unit, API, integration, RBAC, and failure-mode verification |

---

## Application Screenshots

The following screenshots capture the running SQL-TRUST web interface across its primary operational views.

### 1. Enterprise Cyber Recovery Dashboard

High-level operational cockpit displaying live SQL Server engine connectivity (`localhost\SQLEXPRESS`), SeaweedFS WORM vault status (`sqltrust-backups-locked`), air-gapped clean-room validation status, active Extended Events telemetry, threat alert counts, clean recovery confidence (`94.5%`), immutable backup inventory, and active DFIR investigations.

![Enterprise Cyber Recovery Dashboard](docs/assets/screenshots/sqltrust-overview.jpg)

### 2. Database Protection & Immutable Backup Storage

Database discovery and protection registry connected via `sys.databases`, showing database state (`ONLINE`), recovery model (`SIMPLE` / `FULL`), scope separation between system and user databases, protection registration status, and backup execution controls.

![Database Protection & Immutable Backup Storage](docs/assets/screenshots/sqltrust-database-protection.jpg)

### 3. Security Monitoring & Threat Detection

Security operations view presenting active critical and high-severity threat alerts, 24-hour SQL Server Audit and Extended Events telemetry volume, evidence vault bundle status, and MITRE ATT&CK technique mapping (`T1485 Data Destruction`, `T1565 Data Tamper`).

![Security Monitoring & Threat Detection](docs/assets/screenshots/sqltrust-security-monitoring.jpg)

### 4. Cyber Recovery & Sandboxed Restore Validation

Recovery intelligence workspace summarizing validated clean sandboxes with `DBCC CHECKDB` verification, recovery point inventory, continuous LSN backup chains, and cryptographic trust and tamper verification assessments.

![Cyber Recovery & Sandboxed Restore Validation](docs/assets/screenshots/sqltrust-cyber-recovery.jpg)

### 5. Cyber Investigation & Incident Response

Incident investigation view (`INV-20261114-001`) detailing case prioritization, severity scoring, linked cross-module tamper-evident evidence, assigned persona (`SECURITY_ADMIN`), containment playbook tasks, response plans with Separation of Duties, and analyst collaboration.

![Cyber Investigation & Incident Response](docs/assets/screenshots/sqltrust-incident-response.jpg)

---

## Project Setup & Installation

### Prerequisites

- **Operating System:** Windows 10/11, Windows Server, or Linux
- **Python:** 3.12 or higher
- **Node.js:** 18+ and `npm`
- **Database Engine:** Microsoft SQL Server (2019 / 2022 / Express) with **Microsoft ODBC Driver 18 for SQL Server**
- **Container Runtime:** Docker Desktop / Docker Engine (required for SeaweedFS and Module 5 isolated recovery sandboxes)

### 1. Repository & Virtual Environment Setup

```powershell
git clone https://github.com/asipali/SQL-Trust.git
cd "SQL-Trust"

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Environment Configuration

Copy `.env.example` to `.env` and configure your SQL Server instance, backup directory, SeaweedFS endpoint, and application secret:

```powershell
Copy-Item .env.example .env
```

Key variables in `.env.example`:
- `SQL_SERVER` (e.g., `localhost\SQLEXPRESS`), `SQL_DATABASE=SQLTrust_Control`, `SQL_TRUSTED_CONNECTION=yes`
- `SQL_DRIVER=ODBC Driver 18 for SQL Server`
- `SEAWEEDFS_ENDPOINT_URL=http://127.0.0.1:8333`, `SEAWEEDFS_BUCKET=sqltrust-backups-locked`
- `SECRET_KEY` (replace the placeholder with a secure random value for non-development use)

### 3. Start SeaweedFS Object Storage

```powershell
docker compose -f deployment/docker-compose.yml up -d
```

This binds SeaweedFS Master (`9333`), Volume (`8888`), and S3 API (`8333`) strictly to `127.0.0.1` using the identities defined in `deployment/seaweedfs-s3.json`.

### 4. SQL Server Telemetry Configuration (Optional for Live Telemetry)

Setup scripts for SQL Server Audit and Extended Events are provided in `scripts/`:
- `scripts/setup_sql_audit.sql` and `scripts/verify_audit_configuration.sql`
- `scripts/setup_extended_events.sql` and `scripts/verify_extended_events.sql`

### 5. Initialize Control Database & Seed Demo Data

```powershell
# Initialize SQLTrust_Control schema
python -c "from backend.database import init_db; init_db(); print('SQLTrust_Control initialized.')"

# Optional: Populate synthetic demo data across Modules 1-6 and demo RBAC accounts
python scripts/seed_demo_data.py
```

### 6. Start Backend (FastAPI)

```powershell
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

- **API Base:** `http://127.0.0.1:8000`
- **Interactive OpenAPI Docs:** `http://127.0.0.1:8000/docs`

### 7. Start Frontend (React + Vite)

```powershell
cd frontend
npm install
npm run dev
```

- **Web Application:** `http://localhost:5173`

---

## Testing & Validation

SQL-TRUST includes an automated Pytest suite under `tests/` covering unit, API, integration, RBAC, and failure-mode scenarios across all six modules (**205 collected tests across 31 `test_*.py` modules**).

Run the test suite from the repository root:

```powershell
.\.venv\Scripts\pytest.exe -v
```

Additional standalone verification and diagnostic scripts are located in `scripts/` (including environment checks in `scripts/check_environment.py`, detection rule verification in `scripts/test_all_ten_rules.py`, SeaweedFS Object Lock checks in `scripts/test_seaweedfs_object_lock.py`, and responsive navbar verification in `scripts/verify_navbars_viewports.py`).

> **Note:** End-to-end live SQL Server backup, restore, and Docker sandbox execution tests depend on local SQL Server, ODBC Driver 18, and Docker daemon availability, whereas unit and API suites use isolated test fixtures.

---

## Repository Structure

```text
SQL Trust/
├── backend/
│   ├── api/v1/              # FastAPI routers (auth, backups, databases, forensics, investigations, recovery, response_plans, restore, security, storage, workflows)
│   ├── models/              # SQLAlchemy ORM models for all 6 modules and RBAC
│   ├── schemas/             # Pydantic v2 request/response schemas
│   ├── services/
│   │   ├── backup/          # Module 1 backup execution & verification engine
│   │   ├── forensics/       # Module 3 baseline collector, schema/config/principal analyzers, timeline engine
│   │   ├── investigation/   # Module 6 case, workflow, response plan, intake, correlation & dossier services
│   │   ├── recovery/        # Module 4 discovery, LSN chain analyzer, trust, eligibility & recommendation engines
│   │   ├── restore/         # Module 5 17-state FSM, S3 staging, Docker sandbox, restore, DBCC validation & reporting
│   │   ├── security/        # Module 2 Audit/XE collectors, normalizer, rule engine, Ed25519 signer & archiver
│   │   └── storage/         # SeaweedFS S3 provider & Object Lock manifest handling
│   ├── scripts/             # Backend demo data seeder
│   ├── config.py            # Environment & application settings
│   ├── database.py          # SQLAlchemy engine, session management & init_db
│   └── main.py              # FastAPI entrypoint and CORS configuration
├── frontend/
│   └── src/
│       ├── components/
│       │   ├── layout/      # TopNavbar, responsive navigation & RBAC persona switcher
│       │   └── views/       # DataProtectionView, SecurityOperationsView, ForensicsView, CyberRecoveryView, AdministrationView
│       └── types/           # TypeScript domain interfaces
├── deployment/              # Docker Compose and SeaweedFS S3 identity configuration
├── docs/
│   ├── assets/screenshots/  # Application screenshots referenced in README.md
│   └── *.md                 # Module specifications, API docs, setup manuals & verification reports
├── scripts/                 # SQL Audit/XE setup scripts, environment checks & verification utilities
├── tests/                   # 31 Pytest test suites (205 collected tests)
├── .env.example             # Environment configuration template
├── pyproject.toml           # Project metadata and tool configuration
└── requirements.txt         # Python dependencies
```

---

## Project Team

SQL-TRUST is developed as a collaborative cybersecurity and database engineering group project focused on resilient SQL Server backup architecture, forensic readiness, and clean-room cyber recovery orchestration.

---

## Future Scope

The following capabilities represent potential future enhancements and are **not** currently implemented:

- Multi-host and distributed SQL Server Availability Group (AG) telemetry aggregation.
- Automated post-recovery promotion workflows for validated clean-room databases.
- External SIEM/SOAR webhook and syslog forwarding integrations for Module 2 alerts and Module 6 dossiers.
- Hardware Security Module (HSM) or external KMS integration for Ed25519 signing key management.

---

## Responsible Use

SQL-TRUST is designed strictly for **authorized database security monitoring, immutable backup governance, forensic investigation, cyber recovery validation, and controlled testing** within environments owned or explicitly authorized by the operator. Do not deploy or run telemetry collectors, forensic inspection, or restore orchestration against unauthorized systems.

---

## License

No `LICENSE` file is currently present in this repository. All rights remain with the repository authors unless a license is explicitly added.

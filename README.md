# SQL-TRUST — SQL Server Cyber Recovery & Forensic Intelligence Platform

**Protect · Detect · Investigate · Recover**

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18.3-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?logo=typescript&logoColor=white)
![Microsoft SQL Server](https://img.shields.io/badge/SQL%20Server-2019%20%2F%202022%20%2F%20Express-CC2927?logo=microsoftsqlserver&logoColor=white)
![SeaweedFS](https://img.shields.io/badge/Storage-SeaweedFS%20S3%20WORM-2E7D32)
![Docker](https://img.shields.io/badge/Sandbox-Docker-2496ED?logo=docker&logoColor=white)

SQL-TRUST is a SQL Server cyber recovery, security monitoring, and forensic intelligence platform. It combines immutable backup management, SQL Server telemetry ingestion, catalog baseline forensics, explainable recovery point trust scoring, isolated Docker sandbox restore validation, and incident response orchestration into a single control plane.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Core Objectives](#core-objectives)
- [System Architecture](#system-architecture)
- [Core Modules](#core-modules)
- [End-to-End Platform Workflow](#end-to-end-platform-workflow)
- [Security Engineering](#security-engineering)
- [Technology Stack](#technology-stack)
- [Application Screenshots](#application-screenshots)
- [Installation & Quick Start](#installation--quick-start)
- [Testing & Validation](#testing--validation)
- [Repository Structure](#repository-structure)
- [Project Team](#project-team)
- [Future Scope](#future-scope)
- [Responsible Use](#responsible-use)
- [License](#license)

---

## Project Overview

Database infrastructure targeted by ransomware or privileged insider threats faces risks beyond simple data loss. Attackers frequently disable SQL Server audit logging, create rogue administrative logins, escalate database roles, plant persistence triggers or encrypted stored procedures, and corrupt or delete backup files before executing destructive payloads.

Simply creating a backup does not establish that it is trustworthy or safe to restore after a cyber incident. A `.bak` or `.trn` file that passes basic media checks may still contain attacker-introduced backdoors, reflect post-compromise privilege escalations, or belong to an incomplete Log Sequence Number (LSN) chain. Restoring an unverified backup directly into production risks reintroducing persistence mechanisms and overwriting forensic evidence.

SQL-TRUST addresses these challenges across seven operational pillars:

1. **Database Backup Protection:** Automates database discovery, recovery model validation, Full/Differential/Transaction Log backups, two-stage verification (`RESTORE VERIFYONLY WITH CHECKSUM` and chunked SHA-256), and archival to SeaweedFS S3 storage.
2. **Cybersecurity Monitoring:** Continuously ingests SQL Server Audit (`.sqlaudit`) and Extended Events (`.xel`) telemetry, deduplicating and evaluating events against 10 rule-based detections mapped to MITRE ATT&CK.
3. **Database Forensic Investigation:** Captures read-only catalog baselines and detects schema mutations, unobservable `WITH ENCRYPTION` objects, principal/privilege escalations, and database configuration drift.
4. **Recovery Point Trust Assessment:** Models LSN chain continuity and evaluates candidate recovery points against security telemetry and forensic drift while suppressing confidence scores when telemetry gaps exist.
5. **Isolated Restoration:** Stages backups using read-only S3 credentials and restores candidate chains inside ephemeral, dedicated-network Docker SQL Server containers.
6. **Recovery Validation:** Executes `DBCC CHECKDB` consistency checks (with repair operations strictly prohibited) and post-restore forensic baseline comparisons before declaring a recovery point validated.
7. **Evidence Preservation:** Signs manifests, recovery validation reports, and case closure dossiers with Ed25519 digital signatures and archives evidentiary bundles to SeaweedFS S3 Object Lock storage.

---

## Core Objectives

- **Ensure Backup Integrity & Immutability** (Module 1): Enforce checksum verification, streaming SHA-256 hashing, LSN manifest recording, and WORM-locked object storage.
- **Maintain Continuous Threat Visibility** (Module 2): Collect, normalize, and deduplicate SQL Server Audit and Extended Events records to surface privilege abuse, DDL tampering, and logging interruptions.
- **Detect Post-Incident Database Drift** (Module 3): Provide deterministic baseline comparisons across schemas, principals, permissions, and instance/database configuration flags.
- **Quantify Recovery Trust Without False Confidence** (Module 4): Separate physical restore eligibility from cyber trust confidence and penalize or withhold scoring when monitoring is blind.
- **Validate Restores in Clean-Room Sandboxes** (Module 5): Prove physical and forensic integrity in isolated Docker SQL Server containers prior to production promotion.
- **Orchestrate Auditable Incident Response** (Module 6): Unify alert intake, chronological timelines, Separation of Duties (SoD) response plans, and signed closure dossiers.

---

## System Architecture

SQL-TRUST is implemented as a decoupled client-server platform with a React/TypeScript single-page application, a FastAPI REST backend (`/api/v1/*`), a SQL Server control database (`SQLTrust_Control`), SeaweedFS S3-compatible object storage, and ephemeral Docker SQL Server sandboxes.

```mermaid
flowchart TB
    subgraph Frontend["Frontend (frontend/src/)"]
        UI["React 18 + TypeScript + Vite SPA<br/>TopNavbar, AuthModal, ExecutiveDashboard and Module Views"]
    end

    subgraph Backend["FastAPI Control Plane (backend/)"]
        API["FastAPI Router (/api/v1/*)"]
        Auth["AuthService and RBAC<br/>PBKDF2-HMAC-SHA256 and HMAC Tokens"]
        M1["Module 1: BackupEngine"]
        M2["Module 2: Security Collectors and RuleEngine"]
        M3["Module 3: ForensicService and Analyzers"]
        M4["Module 4: Recovery Engines<br/>Discovery, Chain, Trust, Eligibility, Rank"]
        M5["Module 5: Restore Orchestrator<br/>Job, Staging, Sandbox, Restore, Validation, Report"]
        M6["Module 6: Investigation Orchestrator<br/>Case, Intake, Timeline, Workflow, Response, Dossier"]
    end

    subgraph Infra["Data, Storage and Isolation Infrastructure"]
        ControlDB[("SQLTrust_Control<br/>Microsoft SQL Server (pyodbc / SQLAlchemy)")]
        TargetSQL[("Target SQL Server Instance<br/>sys.databases, .sqlaudit, .xel")]
        SeaweedFS[("SeaweedFS S3 Vault<br/>sqltrust-backups-locked (Object Lock)")]
        Docker["Docker Recovery Sandbox<br/>mcr.microsoft.com/mssql/server:2022-latest"]
        Keys["Ed25519 Keystore<br/>data/keys/ and Secret-Derived Keys"]
    end

    UI -->|"HTTP / JSON"| API
    API --> Auth
    API --> M1
    API --> M2
    API --> M3
    API --> M4
    API --> M5
    API --> M6

    M1 --> ControlDB
    M2 --> ControlDB
    M3 --> ControlDB
    M4 --> ControlDB
    M5 --> ControlDB
    M6 --> ControlDB

    M1 -->|"BACKUP and VERIFYONLY"| TargetSQL
    M2 -->|"Read Audit and XE Files"| TargetSQL
    M3 -->|"Read-Only Catalog Queries"| TargetSQL

    M1 -->|"Write Backups and Manifests"| SeaweedFS
    M2 -->|"Archive Evidence Bundles"| SeaweedFS
    M3 -->|"Archive Baseline Evidence"| SeaweedFS
    M6 -->|"Archive Closure Dossiers"| SeaweedFS

    M5 -->|"Read-Only Pull: sqltrust_recovery_reader"| SeaweedFS
    M5 -->|"Provision, Restore and DBCC CHECKDB"| Docker

    M2 -->|"Ed25519 Sign and Verify"| Keys
    M5 -->|"Ed25519 Sign and Verify"| Keys
    M6 -->|"Ed25519 Sign and Verify"| Keys
```

---

## Core Modules

### Module 1 — Backup Manager

Implemented in `backend/api/v1/backups.py`, `backend/api/v1/databases.py`, `backend/services/database_service.py`, `backend/services/backup/engine.py`, and `backend/services/storage/`.

- **Database Discovery & Registration:** Queries `sys.databases` to discover live SQL Server databases and separates system databases (`master`, `model`, `msdb`, `tempdb`) from user databases before registration in `ProtectedDatabase`.
- **Supported Backup Types:** Executes `FULL` (`.bak`), `DIFFERENTIAL` (`.bak`), and `TRANSACTION LOG` (`.trn`) backups via `BackupEngine` with per-database thread locks (`get_db_lock`) to prevent concurrent backup collisions.
- **Recovery Model Checks:** Verifies database recovery models (`FULL`, `BULK_LOGGED`, `SIMPLE`) and blocks transaction log backups if the database is not in `FULL` or `BULK_LOGGED` mode.
- **Two-Stage Verification:** Runs SQL Server `RESTORE VERIFYONLY WITH CHECKSUM` on the generated media, followed by chunked 1 MB streaming SHA-256 calculation (`calculate_file_sha256`).
- **SeaweedFS S3 Storage & Manifests:** Uploads backup payloads to SeaweedFS S3 (`SeaweedFSStorageProvider`) with Object Lock retention metadata and generates canonical JSON manifests (`BackupManifest`) recording `FirstLSN`, `LastLSN`, `CheckpointLSN`, `DatabaseBackupLSN`, file size, and SHA-256 checksums.

### Module 2 — Security Monitoring Engine

Implemented in `backend/api/v1/security.py` and `backend/services/security/`.

- **Telemetry Ingestion:** Incrementally reads SQL Server Audit (`.sqlaudit`) files via `AuditCollector` and Extended Events (`.xel`) files via `XECollector`, tracking file offsets and positions in `CollectorCheckpoint`.
- **Normalization & Deduplication:** Normalizes raw audit and XE events into a unified `SecurityEvent` schema (`normalizer.py`) and computes deterministic SHA-256 event fingerprints to prevent duplicate records across file rollovers.
- **Explainable Detection Rules (`rule_engine.py`):** Evaluates incoming events against 10 built-in rules (`DEFAULT_RULES`) with configurable thresholds and time windows:
  - `RULE_001_FAILED_LOGINS` (`HIGH`): Repeated authentication failures within a 300s window.
  - `RULE_002_NEW_PRIVILEGED_LOGIN` (`CRITICAL`): Creation of a new login followed by administrative privilege assignment.
  - `RULE_003_SYSADMIN_CHANGE` (`CRITICAL`): `sysadmin` fixed server role membership mutation.
  - `RULE_004_DATABASE_ROLE_ESCALATION` (`HIGH`): Assignment of `db_owner` or `db_securityadmin` database roles.
  - `RULE_005_PERMISSION_CHANGE` (`MEDIUM`): Sensitive `GRANT`, `DENY`, or `REVOKE` statements.
  - `RULE_006_PRINCIPAL_DELETION` (`HIGH`): `DROP LOGIN` or `DROP USER` commands.
  - `RULE_007_SCHEMA_MUTATION` (`HIGH`): `DROP` or destructive `ALTER` on tables, views, or procedures.
  - `RULE_008_AUDIT_TAMPERING` (`CRITICAL`): Attempts to disable, alter, or drop SQL Server Audit specifications.
  - `RULE_009_XE_INTERRUPTION` (`CRITICAL`): Unauthorized stopping, modification, or deletion of Extended Events sessions.
  - `RULE_010_COLLECTION_GAP` (`HIGH`): Telemetry collection lag or gap exceeding 180s.
- **MITRE ATT&CK Mapping & Alert Lifecycle:** Maps detections to MITRE ATT&CK techniques and manages alert triage states (`NEW`, `ACKNOWLEDGED`, `RESOLVED`, `FALSE_POSITIVE`) with `AlertStatusHistory`.
- **Evidence Archival:** Archives raw `.sqlaudit` and `.xel` files into SeaweedFS Object Lock (`EvidenceArchiver`) with Ed25519 digital signatures (`ManifestSigner`).

### Module 3 — Database Forensics Engine

Implemented in `backend/api/v1/forensics.py` and `backend/services/forensics/`.

- **Baseline Collection (`baseline_collector.py`):** Performs read-only extraction of database schemas, tables, views, stored procedures, functions, triggers, columns, data types, database principals, role memberships, granular permissions, and database configuration options into `ForensicBaseline` and `ForensicBaselineItem` records.
- **Schema & Object Change Detection (`schema_engine.py`):** Compares target states against a baseline to detect `OBJECT_CREATED`, `OBJECT_DROPPED`, and `OBJECT_MODIFIED` events, and flags objects created `WITH ENCRYPTION` as unobservable security risks.
- **Principal & Privilege Analysis (`principal_analyzer.py`):** Detects `USER_ADDED`, `USER_REMOVED`, and flags `ROLE_ESCALATION` (such as `db_owner` and `db_securityadmin`) as `CRITICAL`.
- **Configuration Drift Analysis (`config_analyzer.py`):** Audits changes to security-relevant database settings including `AUTO_CLOSE`, `TRUSTWORTHY`, `PAGE_VERIFY`, and `RECOVERY_MODEL`.
- **Temporal Correlation & Evidence Preservation (`timeline_engine.py`, `evidence_service.py`):** Correlates forensic state findings with Module 2 security events over a configurable time window and preserves forensic evidence artifacts in SeaweedFS.

### Module 4 — Cyber Recovery & State Reconstruction

Implemented in `backend/api/v1/recovery.py` and `backend/services/recovery/`.

- **Recovery Point Discovery (`discovery.py`):** Discovers and catalogues candidate `RecoveryPoint` records from verified Full, Differential, and Transaction Log backups.
- **Backup Chain & LSN Continuity (`chain_analyzer.py`):** Models `Full -> [Differential] -> Log` restore sequences in `RecoveryChain` and `RecoveryChainSegment`, validating LSN continuity and detecting missing intermediate logs or recovery fork mismatches.
- **Cyber Trust Assessment (`trust_engine.py`, `correlator.py`):** Correlates candidate recovery points with Module 2 alerts and Module 3 forensic findings, classifying each point into `HIGH_CONFIDENCE`, `MEDIUM_CONFIDENCE`, `LOW_CONFIDENCE`, or `UNASSESSED`.
- **Telemetry Confidence Guardrails:** Suppresses numeric trust scoring and forces `UNASSESSED` when telemetry collection gaps or unobservable encrypted objects prevent reliable verification.
- **Eligibility & Recommendations (`eligibility_engine.py`, `recommendation_engine.py`):** Evaluates 5-rule technical restore eligibility (`CHAIN_COMPLETENESS`, `LSN_CONTINUITY`, `LOG_SEQUENCE_AVAILABLE`, backup artifact checks) independently from cyber trust, then ranks candidates using a composite score (65% trust confidence, 35% RPO freshness, with penalties for ineligibility and low confidence).

### Module 5 — Restore & Cyber Recovery Validation

Implemented in `backend/api/v1/restore.py` and `backend/services/restore/`.

Module 5 distinguishes between its **seven-phase validation lifecycle** (the operational workflow) and its **17-state internal finite state machine** (`RecoveryJobStateMachine` in `state_machine.py`) that governs deterministic, non-reversible database job transitions (`REQUESTED` → `PREFLIGHT` → `IMAGE_VERIFIED` → `ENVIRONMENT_CREATED` → `BACKUP_STAGING` → `BACKUP_VERIFIED` → `RESTORE_IN_PROGRESS` → `RESTORE_COMPLETED` → `VALIDATION_IN_PROGRESS` → `VALIDATION_COMPLETED` → `EVIDENCE_ARCHIVED` → `REPORT_GENERATED` → `CLEANUP_PENDING` → `CLEANED`, alongside `FAILED`, `INTERRUPTED`, and `MANUAL_REVIEW_REQUIRED`).

**Seven Validation Lifecycle Phases:**

1. **Intake & Policy (`job_service.py`):** Ingests an eligible Module 4 `RecoveryRecommendation`, enforces idempotency keys, and verifies technical eligibility gates.
2. **Administrative Approval:** Enforces approval and Separation of Duties gates before privileged restore execution proceeds.
3. **Backup Staging (`staging_service.py`):** Downloads backup chain segments from SeaweedFS using dedicated read-only `sqltrust_recovery_reader` credentials, validates free disk space, enforces path-traversal containment, and verifies chunked streaming SHA-256 hashes against expected manifests.
4. **Isolated Sandbox (`sandbox_service.py`):** Provisions an ephemeral `mcr.microsoft.com/mssql/server:2022-latest` Docker container on a dedicated bridge network with separate data/log volumes, a read-only (`:ro`) staging mount, loopback-only port binding (`127.0.0.1`), resource limits, `--security-opt no-new-privileges:true`, and an in-memory 32-character ephemeral `sa` password.
5. **Restore Orchestration (`restore_service.py`):** Constructs and executes the ordered `RESTORE DATABASE ... WITH NORECOVERY` sequence up to recovery completion inside the sandbox.
6. **Forensic Validation (`validation_service.py`):** Runs `DBCC CHECKDB ([target_database_name]) WITH NO_INFOMSGS, ALL_ERRORMSGS, TABLERESULTS` (with database repair strictly prohibited), inspects principals/roles/triggers/procedures, compares against Module 3 golden baselines, and assigns a 4-tier validation outcome (`VALIDATED`, `FAILED`, `INCONCLUSIVE`, or `REQUIRES_INVESTIGATION`).
7. **Evidence Management & Final Reporting (`report_service.py`):** Collects job artifacts into an append-only chain of custody (`RecoveryChainOfCustody`) and generates Ed25519-signed JSON and Markdown/certificate reports (`RecoveryFinalReport`).

### Module 6 — Cyber Investigation & Incident Response Orchestration

Implemented in `backend/api/v1/investigations.py`, `backend/api/v1/workflows.py`, `backend/api/v1/response_plans.py`, and `backend/services/investigation/`.

- **Incident Intake & Case Management (`intake_service.py`, `case_service.py`):** Creates and manages `InvestigationCase` records across lifecycle stages (`New`, `Triage`, `Scoping`, `Containment`, `Eradication`, `Recovery Validation`, `Closure`, `Archived`).
- **Classification & Triage (`classification_engine.py`):** Automates intake of Module 2 alerts, Module 3 drift findings, and Module 4 anomalies with MITRE ATT&CK technique mapping (`CaseMitreTechnique`).
- **Chronological Timeline & Correlation (`timeline_engine.py`, `correlation_engine.py`):** Synthesizes security alerts, forensic drift, database audit logs, and analyst notes into a unified chronological investigation timeline.
- **Response Workflows & Playbooks (`workflow_service.py`, `task_service.py`, `response_service.py`):** Executes phase-gated investigation workflows, role-assigned containment/eradication/recovery tasks, and Separation of Duties (SoD) response plan approvals (`IncidentResponsePlan`, `ResponsePlanAction`).
- **Analyst Collaboration & Evidence Linking:** Supports `AnalystCollaborationComment`, `CaseEvidenceLink`, and append-only `CaseAuditLog` records.
- **Dossier Reporting (`dossier_service.py`):** Compiles structured JSON and GitHub-Flavored Markdown closure dossiers, signs closure manifests with Ed25519, and archives them to SeaweedFS WORM storage.

---

## End-to-End Platform Workflow

```mermaid
flowchart LR
    A["1. Database Discovery<br/>(sys.databases)"] --> B["2. Backup Creation<br/>(Full / Differential / Log)"]
    B --> C["3. Integrity Verification<br/>(VERIFYONLY + SHA-256 + S3)"]
    C --> D["4. Security Telemetry<br/>(.sqlaudit and .xel)"]
    D --> E["5. Forensic Analysis<br/>(Baselines and Drift Diff)"]
    E --> F["6. Recovery Assessment<br/>(LSN Chain and Trust Score)"]
    F --> G{"7. Eligibility and<br/>Approval Gate (SoD)"}
    G -->|"Eligible and Approved"| H["8. Isolated Sandbox Restore<br/>(Docker SQL Server 2022)"]
    G -->|"Ineligible or Rejected"| F
    H --> I["9. DBCC CHECKDB and<br/>Forensic Validation"]
    I -->|"VALIDATED"| J["10. Evidence Preservation<br/>(Ed25519 + Object Lock)"]
    I -->|"FAILED or REQUIRES_INVESTIGATION"| K["Escalate to Case<br/>Investigation (Module 6)"]
    J --> L["11. Closure Dossier<br/>and Reporting"]
```

---

## Security Engineering

| Mechanism | Verified Implementation | Role in Security & Recovery Assurance |
|---|---|---|
| **SHA-256 Streaming Verification** | 1 MB chunked hashing in `backend/services/backup/engine.py` and `backend/services/restore/staging_service.py` | Verifies backup payload integrity without loading large files into memory |
| **Ed25519 Digital Signatures** | `ManifestSigner` (`backend/services/security/signer.py`), `RecoveryReportingService` (`report_service.py`), and `DossierService` (`dossier_service.py`) | Provides asymmetric signature verification for evidence archives, recovery reports, and closure dossiers *(Note: Ed25519 is implemented; RSA-4096 is not implemented in the codebase)* |
| **SeaweedFS S3 & Object Lock** | `SeaweedFSStorageProvider` (`backend/services/storage/seaweedfs.py`) targeting `sqltrust-backups-locked` with `COMPLIANCE` mode | Supports WORM retention for backups and evidentiary bundles when SeaweedFS is configured with Object Lock |
| **S3 Credential Restrictions** | `deployment/seaweedfs-s3.json` defines `sqltrust-admin`, `sqltrust-backup-writer` (`Read`, `Write`, `List`), and `sqltrust-recovery-reader` (`Read`, `List`) | `RecoveryStagingService` uses `sqltrust_recovery_reader` so restore staging cannot overwrite or delete stored backups |
| **Path Containment** | `os.path.realpath` boundary checks raising `PathTraversalAttackError` in `staging_service.py` | Blocks directory traversal when materializing S3 object keys into `data/recovery_staging` |
| **Docker Sandbox Isolation** | `RecoverySandboxService` (`sandbox_service.py`) provisions a dedicated bridge network, `:ro` staging mount, `127.0.0.1` loopback port binding, `--cpus`, `-m`, `--pids-limit 150`, `--security-opt no-new-privileges:true`, and in-memory 32-char `sa` password | Isolates restore execution from external networks and prevents container privilege escalation or credential persistence |
| **SQL Server Audit & Extended Events** | `AuditCollector`, `XECollector`, and T-SQL setup scripts in `scripts/` | Captures authentication, DDL, role escalation, and audit-tampering telemetry |
| **Role-Based Access Control (RBAC)** | `AuthService` (`backend/services/auth_service.py`) with 7 canonical roles (`SECURITY_ADMIN`, `INCIDENT_APPROVER`, `SENIOR_ANALYST`, `INVESTIGATION_ANALYST`, `INCIDENT_REVIEWER`, `AUDITOR`, `READ_ONLY_REVIEWER`), PBKDF2-HMAC-SHA256 passwords, HMAC tokens, last-admin protection, and `AuthAuditLog` | Enforces least-privilege access across UI routes and API operations |
| **Recovery Execution Safeguards** | `RecoveryJobStateMachine` (17 states, non-reversible transitions), 5-rule technical eligibility gates, and prohibition of `DBCC` repair flags in `validation_service.py` | Prevents premature state jumps and preserves forensic evidence during validation |

> **Runtime Caveat:** Storage immutability, sandbox isolation, and telemetry collection guarantees depend on running SeaweedFS with the `deployment/seaweedfs-s3.json` configuration, Docker Engine availability, and configured SQL Server Audit / Extended Events sessions.

---

## Technology Stack

| Layer | Technology | Version / Specification (from Repository) | Purpose |
|---|---|---|---|
| **Frontend** | React, TypeScript, Vite | React `^18.3.1`, TypeScript `^5.6.3`, Vite `^5.4.11` | Single-page control plane UI |
| **UI & Visualization** | Tailwind CSS, Lucide React, Framer Motion, Three.js, Axios | Tailwind `^3.4.15`, Lucide `^0.468.0`, Framer Motion `^14.14.0`, Three `^0.187.0`, Axios `^1.7.9` | Styling, icons, animations, 3D threat activity view, HTTP client |
| **Backend** | Python, FastAPI, Uvicorn, Pydantic | Python `>=3.12`, FastAPI `>=0.115.0`, Uvicorn `>=0.32.0`, Pydantic `>=2.9.2`, pydantic-settings `>=2.6.0` | REST API v1, validation, and service orchestration |
| **Database & ORM** | Microsoft SQL Server, SQLAlchemy, pyodbc, Alembic | SQLAlchemy `>=2.0.36`, pyodbc `>=5.2.0`, Alembic `>=1.14.0`, ODBC Driver 18 / 17 | Control database (`SQLTrust_Control`) and target SQL Server integration |
| **Object Storage** | SeaweedFS, Boto3 | `chrislusf/seaweedfs:latest`, Boto3 `>=1.35.0` | S3-compatible backup and WORM evidence storage |
| **Cryptography** | `cryptography`, Python `hashlib` / `hmac` | `cryptography>=43.0.3` (Ed25519), SHA-256, PBKDF2-HMAC-SHA256 | Streaming hashes, asymmetric signing, password and token security |
| **Containerization** | Docker & Docker Compose | `mcr.microsoft.com/mssql/server:2022-latest` | SeaweedFS deployment and isolated recovery sandboxes |
| **Testing** | Pytest, HTTPX | `pytest>=8.3.3`, `httpx>=0.27.2` | Automated unit, API, integration, RBAC, and failure-mode tests |

---

## Application Screenshots

### 1. Enterprise Cyber Recovery Dashboard

Displays the primary control-plane overview (`ExecutiveDashboard`), including SQL Server Engine status (`localhost\SQLEXPRESS`), SeaweedFS WORM Vault status (`sqltrust-backups-locked`, 30-day Object Lock), Air-Gapped Clean-Room validation status, Telemetry & Audit Stream posture, Active Threat Alerts, Clean Recovery Confidence (`94.5%`), Immutable Backups (`19`), and DFIR Investigations (`1`).

![Enterprise Cyber Recovery Dashboard](Screnshots/4.jpeg)

### 2. Database Protection & Immutable Backup Storage

Shows the `DataProtectionView` interface connected via `sys.databases`, listing discovered SQL Server databases (`master`, `model`, `msdb`, `SQLTrust_Control`), their online state, recovery model (`SIMPLE`), scope (`System` / `User Database`), protection registration status, and backup execution controls.

![Database Protection & Immutable Backup Storage](Screnshots/5.jpeg)

### 3. Security Monitoring & Threat Detection

Presents the `SecurityOperationsView` dashboard with active critical threats, high-severity alerts, 24-hour captured audit and Extended Events telemetry (`50` events), evidence vault bundle count, Ring Buffer Engine status, and MITRE ATT&CK technique tags (`T1485 Data Destruction`, `T1565 Data Tamper`).

![Security Monitoring & Threat Detection](Screnshots/3.jpeg)

### 4. Cyber Recovery & Sandboxed Restore Validation

Illustrates the `CyberRecoveryView` workspace summarizing validated clean sandboxes (`1` `DBCC CHECKDB` verified), recovery point inventory (`17`), continuous LSN backup chains (`5`), and cryptographic trust & tamper verification assessments (`15`).

![Cyber Recovery & Sandboxed Restore Validation](Screnshots/2.jpeg)

### 5. Cyber Investigation & Incident Response

Shows the `InvestigationOverview` module for case `INV-20261114-001` (*ERP Ransomware & Unauthorized Privilege Escalation Incident*, severity `9.2 / 10.0`), including linked cross-module evidence (`5`), assigned persona (`SECURITY_ADMIN`), containment playbook tasks, response plans with Separation of Duties, and analyst collaboration tabs.

![Cyber Investigation & Incident Response](Screnshots/1.jpeg)

---

## Installation & Quick Start

### Prerequisites

- **OS:** Windows 10/11, Windows Server, or Linux
- **Python:** 3.12+
- **Node.js:** 18+ and `npm`
- **Database:** Microsoft SQL Server (2019 / 2022 / Express) with **ODBC Driver 18 for SQL Server** (or Driver 17)
- **Containers:** Docker Desktop or Docker Engine (for SeaweedFS and Module 5 sandboxes)

### 1. Clone & Create Python Virtual Environment

```powershell
git clone https://github.com/asipali/SQL-Trust.git
cd "SQL-Trust"

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure Environment Variables

```powershell
Copy-Item .env.example .env
```

Review `.env` and adjust settings to match your local environment (see `backend/config.py` and `.env.example`):
- `SQL_SERVER` (default: `localhost\SQLEXPRESS`)
- `SQL_DATABASE` (default: `SQLTrust_Control`)
- `SQL_TRUSTED_CONNECTION` (`yes` for Windows Authentication, or supply `SQL_USER` and `SQL_PASSWORD`)
- `SQL_DRIVER` (default: `ODBC Driver 18 for SQL Server`)
- `SEAWEEDFS_ENDPOINT_URL` (default: `http://127.0.0.1:8333`) and `SEAWEEDFS_BUCKET` (default: `sqltrust-backups-locked`)
- `SECRET_KEY` (set a secure random key outside local development)

### 3. Start SeaweedFS Infrastructure

```powershell
docker compose -f deployment/docker-compose.yml up -d
```

This starts `sqltrust-seaweedfs` bound to `127.0.0.1` on ports `9333` (Master), `8888` (Volume), and `8333` (S3 API) using `deployment/seaweedfs-s3.json`.

### 4. Configure SQL Server Telemetry (Optional for Live Audit/XE)

Run the SQL scripts in `scripts/` against your SQL Server instance if collecting live telemetry:
- `scripts/setup_sql_audit.sql` and `scripts/verify_audit_configuration.sql`
- `scripts/setup_extended_events.sql` and `scripts/verify_extended_events.sql`

### 5. Initialize Control Database & Seed Demo Data

```powershell
# Initialize SQLTrust_Control schema
python -c "from backend.database import init_db; init_db(); print('SQLTrust_Control initialized.')"

# Optional: Seed synthetic demo data across all 6 modules and demo RBAC accounts
python scripts/seed_demo_data.py
```

### 6. Start Backend (FastAPI)

```powershell
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

- **API Base:** `http://127.0.0.1:8000`
- **Swagger UI:** `http://127.0.0.1:8000/docs`

### 7. Start Frontend (React + Vite)

```powershell
cd frontend
npm install
npm run dev
```

- **Web Application:** `http://localhost:5173` (configured in `frontend/vite.config.ts`)

---

## Testing & Validation

The `tests/` directory contains **31 `test_*.py` test modules** with **205 collected Pytest tests** (`pytest --collect-only -q`), covering unit, API, integration, RBAC, and failure-mode scenarios across all six modules.

Run the test suite from the repository root:

```powershell
.\.venv\Scripts\pytest.exe -v
```

Additional standalone verification and diagnostic scripts are available in `scripts/` (such as `scripts/check_environment.py`, `scripts/test_all_ten_rules.py`, `scripts/test_seaweedfs_object_lock.py`, and `scripts/verify_navbars_viewports.py`).

> **Verification Note:** End-to-end tests involving live SQL Server backups, restores, and Docker sandbox containers require a running SQL Server instance, ODBC Driver 18, and Docker daemon. Unit and API tests use isolated fixtures.

---

## Repository Structure

```text
SQL Trust/
├── backend/
│   ├── api/v1/              # FastAPI v1 endpoints (auth, backups, databases, forensics, investigations, recovery, response_plans, restore, security, storage, workflows)
│   ├── models/              # SQLAlchemy ORM models (auth, backup, forensics, investigation, recovery, restore, security)
│   ├── schemas/             # Pydantic v2 schemas
│   ├── scripts/             # Demo data seeder (seed_demo_data.py)
│   ├── services/
│   │   ├── auth_service.py  # RBAC, PBKDF2-HMAC-SHA256, HMAC tokens & AuthAuditLog
│   │   ├── database_service.py
│   │   ├── backup/          # Module 1: BackupEngine
│   │   ├── forensics/       # Module 3: baseline collector, schema/principal/config analyzers, timeline & evidence
│   │   ├── investigation/   # Module 6: case, intake, classification, correlation, timeline, workflow, task, response & dossier
│   │   ├── recovery/        # Module 4: discovery, chain analyzer, correlator, trust, eligibility & recommendation
│   │   ├── restore/         # Module 5: job, state machine, staging, sandbox, restore, validation & reporting
│   │   ├── security/        # Module 2: Audit/XE collectors, normalizer, rule engine, Ed25519 signer, archiver & health
│   │   └── storage/         # SeaweedFS S3 provider & manifest utilities
│   ├── config.py            # Pydantic Settings configuration
│   ├── database.py          # SQLAlchemy engine, pyodbc connection builder & init_db()
│   └── main.py              # FastAPI application entrypoint & CORS middleware
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── auth/        # AuthModal.tsx
│   │   │   ├── dashboard/   # ExecutiveDashboard.tsx
│   │   │   ├── investigation/ # InvestigationOverview.tsx
│   │   │   ├── layout/      # TopNavbar.tsx
│   │   │   └── views/       # DataProtectionView, SecurityOperationsView, ForensicsView, CyberRecoveryView, AdministrationView
│   │   ├── services/        # investigationService.ts
│   │   ├── types/           # TypeScript domain models
│   │   ├── utils/           # Frontend helpers
│   │   └── App.tsx
│   ├── package.json
│   └── vite.config.ts
├── deployment/
│   ├── docker-compose.yml   # Local SeaweedFS container definition
│   └── seaweedfs-s3.json    # S3 identities (admin, backup-writer, recovery-reader)
├── docs/                    # Architecture, API, setup guides & verification reports
├── Screnshots/              # Original application screenshots (1.jpeg - 5.jpeg)
├── scripts/                 # SQL Audit/XE setup scripts, environment checks & verification utilities
├── tests/                   # 31 Pytest test files (205 collected tests)
├── .env.example             # Environment variable template
├── pyproject.toml           # Project metadata, Pyright/Pyrefly & Pytest config
├── pytest.ini               # Pytest configuration
├── requirements.txt         # Python dependencies
└── README.md
```

---

## Project Team

- **Asip Ali**
- **Mohan Prasad**

SQL-TRUST is a collaborative group project developed by Asip Ali and Mohan Prasad, focused on SQL Server database security, cyber recovery, forensic intelligence, and recovery validation.

---

## Future Scope

The following items represent potential future enhancements and are **not** currently implemented in the repository:

- Multi-instance and SQL Server Availability Group (AG) centralized telemetry aggregation.
- Automated promotion workflows from validated clean-room sandboxes to production targets.
- External SIEM/SOAR webhook and syslog forwarding for Module 2 alerts and Module 6 dossiers.
- External KMS or Hardware Security Module (HSM) integration for Ed25519 signing keys.

---

## Responsible Use

SQL-TRUST is intended exclusively for **authorized database security monitoring, backup management, forensic investigation, cyber recovery, and controlled validation** in environments owned or explicitly authorized by the operator. Do not deploy telemetry collectors, forensic inspection, or restore orchestration against unauthorized systems.

---

## License

No `LICENSE` file is currently present in this repository.

# Vezha Development Work Breakdown Structure (WBS)

This document provides a **structured WBS** for the entire Vezha SaaS system, including clear **Inputs**, **Outputs**, **What Should Be Done**, and **Definition of Done (DoD)** for each task.

---

## 1️⃣ Client (C# App Agent)

### 1.1 Initialize Project
- **Input:** Architectural requirements, .NET environment setup  
- **Output:** Project scaffold with clean architecture structure  
- **What Should Be Done:**  
  - Create .NET solution with separate projects: Core, Infrastructure, and Agent.  
  - Configure dependency injection, logging, and configuration providers.  
- **DoD:** Application compiles and runs “Hello, Vezha Agent” via CLI.

### 1.2 Implement Snapshot Collectors
- **Input:** Hardware metric requirements (CPU, RAM, disk, network)  
- **Output:** Background services collecting snapshots  
- **What Should Be Done:** Implement periodic metrics collection using `System.Diagnostics` and `PerformanceCounter`.  
- **DoD:** Metrics are collected and logged every 10 seconds.

### 1.3 Implement gRPC Client for Ingress
- **Input:** Proto definitions for communication  
- **Output:** Functional gRPC client library integrated into the agent  
- **What Should Be Done:** Generate client stubs from proto, connect to Ingress Controller, stream data and receive commands.  
- **DoD:** Agent successfully connects and transmits metrics snapshot to Ingress.

### 1.4 Implement Command Executor
- **Input:** Command queue messages from Ingress  
- **Output:** Execution results (start, stop, logs, etc.)  
- **What Should Be Done:** Map commands to OS-level actions using PowerShell or Process API.  
- **DoD:** Commands execute safely and results are returned through gRPC.

### 1.5 Self-Upgrade Module
- **Input:** Service-provided version info  
- **Output:** Auto-updated binary after checksum verification  
- **What Should Be Done:** Compare local and remote versions, download and restart if newer.  
- **DoD:** Agent self-updates without manual intervention.

---

## 2️⃣ Ingress Controller (C# ASP + gRPC)

### 2.1 Project Setup
- **Input:** System architecture  
- **Output:** ASP.NET Core gRPC service project  
- **What Should Be Done:** Scaffold service with license validation middleware.  
- **DoD:** gRPC service runs and exposes defined methods.

### 2.2 Implement License Validation
- **Input:** API license endpoint, database credentials  
- **Output:** Middleware verifying license keys on each gRPC call  
- **What Should Be Done:** Fetch license data from API and cache it.  
- **DoD:** Invalid licenses blocked before message processing.

### 2.3 Handle Snapshot Stream
- **Input:** Snapshot data from clients  
- **Output:** Messages to SnapshotQueue  
- **What Should Be Done:** Parse, validate, and push snapshots to queue.  
- **DoD:** Snapshots appear in message queue with correct format.

### 2.4 Handle Command Exchange
- **Input:** CommandQueue, ResultQueue, client connection  
- **Output:** Command results, execution acknowledgments  
- **What Should Be Done:** Relay commands between queues and clients atomically.  
- **DoD:** Commands processed exactly-once with result tracking.

### 2.5 Logging & Observability
- **Input:** System logs, metrics endpoints  
- **Output:** Centralized log entries and Prometheus metrics  
- **What Should Be Done:** Integrate Serilog + Prometheus.  
- **DoD:** Logs visible in dashboard and metrics scrappable.

---

## 3️⃣ Proto Files

### 3.1 Define Message Schemas
- **Input:** Communication requirements (Agent ↔ Ingress, Ingress ↔ API)  
- **Output:** `.proto` files defining messages and services  
- **What Should Be Done:** Define messages for Snapshot, Command, License, Result.  
- **DoD:** `.proto` files compile successfully and generate code in both C# and TS.

### 3.2 Integrate gRPC Code Generation
- **Input:** `.proto` files  
- **Output:** Auto-generated C# and TypeScript gRPC bindings  
- **What Should Be Done:** Configure build pipeline to regenerate gRPC code on proto change.  
- **DoD:** Both backend and frontend can import generated interfaces.

---

## 4️⃣ Entities (Database Models)

### 4.1 Define Entities & Relations
- **Input:** Business requirements from service design  
- **Output:** ER diagram + ORM models (e.g., PostgreSQL schema)  
- **What Should Be Done:**  
  Entities: Profile, Account, Subaccount, Instance, Orders, Payments, AlertSettings, Alerts, Incidents, Reports  
- **DoD:** Entities created, relations defined, migrations generated.

### 4.2 Define Entity Types
- **Input:** Data types for each field  
- **Output:** Type definitions and validation rules  
- **What Should Be Done:** Ensure correct data typing (UUIDs, timestamps, enums).  
- **DoD:** Type-safe entities and consistent validation across API.

---

## 5️⃣ API (REST / WebSocket)

### 5.1 Project Setup
- **Input:** Proto and entity definitions  
- **Output:** NestJS / ASP.NET API structure  
- **What Should Be Done:** Scaffold REST + WS modules, configure DI and DB.  
- **DoD:** API server runs with health check.

### 5.2 Implement License Validation
- **Input:** License data store  
- **Output:** Middleware validating each request  
- **What Should Be Done:** JWT / key validation for endpoints.  
- **DoD:** Requests rejected for invalid license keys.

### 5.3 Implement Business Logic Modules
- **Input:** Entities, repositories  
- **Output:** CRUD and workflow endpoints  
- **What Should Be Done:** Develop services for alerts, reports, payments, and incidents.  
- **DoD:** All endpoints functional and covered by unit tests.

### 5.4 WebSocket Streams
- **Input:** Real-time events (alerts, snapshots, incidents)  
- **Output:** WS messages to frontend clients  
- **What Should Be Done:** Integrate event gateway or WebSocket server.  
- **DoD:** Live updates visible in Angular dashboard.

---

## 6️⃣ Workers (Async / Cron)

### 6.1 Job Processor Setup
- **Input:** Queue configuration, job types  
- **Output:** Running worker instance  
- **What Should Be Done:** Implement consumers for JobQueue and command retries.  
- **DoD:** Workers process jobs reliably with retry logic.

### 6.2 Scheduled Tasks
- **Input:** Cron schedule definitions  
- **Output:** Automated periodic actions  
- **What Should Be Done:** Implement scheduler for cleanup, billing, and reporting.  
- **DoD:** Scheduled tasks run at configured intervals.

---

## 7️⃣ Frontend (Angular)

### 7.1 Setup & Theming
- **Input:** API endpoints, UI spec  
- **Output:** Angular project with routing and styling  
- **What Should Be Done:** Configure app structure, TailwindCSS, and basic layout.  
- **DoD:** UI loads home/dashboard routes.

### 7.2 Dashboard & Charts
- **Input:** Snapshot data via WS  
- **Output:** Realtime visualizations  
- **What Should Be Done:** Build metrics dashboard with charts and KPIs.  
- **DoD:** Charts auto-refresh with live metrics.

### 7.3 CRUD Interfaces
- **Input:** Entity endpoints  
- **Output:** Management UI for accounts, alerts, incidents, etc.  
- **What Should Be Done:** Develop reactive forms and tables.  
- **DoD:** Fully functional CRUD with validation.

---

## 8️⃣ DevOps / Infrastructure

### 8.1 CI/CD Setup
- **Input:** GitHub Actions templates  
- **Output:** Build, test, deploy pipelines  
- **What Should Be Done:** Add jobs for API, agent, frontend.  
- **DoD:** Code deployed to dev on push.

### 8.2 Containerization
- **Input:** Dockerfiles for each component  
- **Output:** Versioned Docker images  
- **What Should Be Done:** Create multi-stage Dockerfiles with health checks.  
- **DoD:** Containers build and run locally.

### 8.3 Monitoring & Logging
- **Input:** Metrics and logs from all services  
- **Output:** Centralized observability stack  
- **What Should Be Done:** Integrate Grafana, Prometheus, Loki.  
- **DoD:** System metrics and logs visible in dashboards.

# Vezha System Architecture

## 🧩 Overview

This document describes the full architecture of the **Vezha** SaaS system, including the client, ingress controller, backend API, workers, message queues, and frontend.

---

## 🧱 Architecture Diagram

```mermaid
flowchart TB

    %% ================================
    %% SECTION: CLIENT SIDE
    %% ================================
    subgraph Client_Side["Client Side"]
        CSharpApp["🏠 Client (C# App Server)\n• Runs locally on user machine\n• Executes commands\n• Sends snapshots"]
    end

    %% ================================
    %% SECTION: INGRESS CONTROLLER
    %% ================================
    subgraph Ingress["Ingress Controller (C# ASP gRPC)"]
        IngressCtrl["🌐 Ingress gRPC Controller\n• Verifies license key\n• Accepts snapshots\n• Forwards commands\n• Streams client state"]
    end

    %% ================================
    %% SECTION: QUEUE SYSTEM
    %% ================================
    subgraph Queues["Message Queues"]
        CmdQueue["📤 Command Queue\n(ingress → client)"]
        ResultQueue["📥 Command Result Queue\n(client → ingress)"]
        SnapshotQueue["🧩 Snapshot Queue\n(client → ingress)"]
        JobQueue["🕓 Worker Job Queue\n(api → workers)"]
    end

    %% ================================
    %% SECTION: API & BUSINESS LOGIC
    %% ================================
    subgraph API["Backend API Layer"]
        APIServer["🧠 API (REST / WS)\n• Business logic\n• License management\n• User & org data\n• Forwards jobs to queues"]
    end

    %% ================================
    %% SECTION: WORKERS
    %% ================================
    subgraph Workers["Background Workers"]
        Worker1["⚙️ Worker(s)\n• Consume JobQueue\n• Run delayed jobs / crons"]
    end

    %% ================================
    %% SECTION: FRONTEND
    %% ================================
    subgraph Frontend["Frontend"]
        AngularApp["💻 Angular App\n• Communicates only with API\n• Uses REST + WebSocket"]
    end

    %% ================================
    %% FLOWS & CONNECTIONS
    %% ================================

    %% Frontend <-> API
    AngularApp <--> APIServer

    %% API -> Queue (Workers)
    APIServer --> JobQueue
    JobQueue --> Worker1

    %% Ingress <-> Queues <-> Client
    IngressCtrl --> CmdQueue
    CmdQueue --> CSharpApp
    CSharpApp --> ResultQueue
    ResultQueue --> IngressCtrl
    CSharpApp --> SnapshotQueue
    SnapshotQueue --> IngressCtrl

    %% Ingress <-> API
    IngressCtrl <--> APIServer

    %% Direction labels
    classDef group fill:#f5f5f5,stroke:#ccc,stroke-width:1px;
    class Client_Side,Ingress,Queues,API,Workers,Frontend group;
```

---

## 🧩 Explanation for Developers

| Component | Tech | Purpose |
|------------|------|----------|
| **Client (C# App)** | .NET (self-hosted) | Executes commands from the command queue and uploads snapshots. |
| **Ingress Controller** | ASP.NET + gRPC | Handles authentication, command routing, and bidirectional streaming between client and system. |
| **Message Queues** | RabbitMQ / NATS / Redis Streams | Used for atomic command dispatch, result tracking, and snapshot ingestion. |
| **API Layer** | ASP.NET / NestJS REST + WebSocket | Main business logic, auth, job dispatch, and API for frontend. |
| **Workers** | Queue consumers | Execute async tasks, scheduled jobs, and background processes. |
| **Frontend** | Angular | Calls API endpoints, subscribes to WebSockets for real-time updates. |

---

## 🔑 Key Notes

- **Security:** All communications between client and ingress are encrypted (mTLS or JWT-based).  
- **Scalability:** Queues allow horizontal scaling of workers and ingress controllers.  
- **Fault-tolerance:** Each queue message is atomic and idempotent to ensure reliable command execution.  
- **Future Additions:** Database (PostgreSQL) and cache (Redis) can be easily integrated into the API and worker layers.  

---

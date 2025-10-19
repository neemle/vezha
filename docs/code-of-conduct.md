Perfect! Here’s the **final, fully updated `CODE_OF_CONDUCT.md`**, with explicit rules for **LLM-generated code review and verification** integrated throughout the document. It’s ready to commit.

---

# Code-of-Conduct – Distributed Asynchronous Team

*(for projects that use multiple technologies – Node.js, TypeScript, Rust, Go, Python, etc.)*

---

## 1️⃣ Naming & Style Conventions

| Layer / Context           | Preferred Style                                                                                                                                                                                                                                   | Example                                          |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| **JSON payloads**         | `camelCase` for property names                                                                                                                                                                                                                    | `{ userName: "alice", emailAddress: "a@b.com" }` |
| **REST paths**            | `kebab-case` (dash-separated)                                                                                                                                                                                                                     | `/users/{user-id}/orders`                        |
| **Node/TS source code**   | Standard TS conventions (ESLint + Prettier) – `camelCase`, PascalCase for types, interfaces and classes.                                                                                                                                          | `class UserService { … }`                        |
| **Other languages**       | Adopt the idiomatic style of that language *inside the layer itself*; e.g. Rust uses `snake_case` for identifiers, Go uses `CamelCase`.  This applies only to the *internal* implementation – the exported API must still follow the rules above. |                                                  |
| **File names**            | Consistent with language conventions – TS uses `kebab-case`, Rust uses `snake_case`, Go uses `snake_case`.                                                                                                                                        | `user-service.ts`, `user_service.rs`             |
| **Environment variables** | Always `UPPER_SNAKE_CASE`.                                                                                                                                                                                                                        | `DATABASE_URL`, `JWT_SECRET`                     |
| **Database columns**      | Prefer `snake_case` for SQL tables (PostgreSQL, etc.).                                                                                                                                                                                            | `user_id`, `created_at`                          |

> **Rule:** *If a library or framework already prescribes a naming style (e.g. GraphQL schema uses camelCase), use that style in the inner part of that module.*

---

## 2️⃣ Layered Architecture

```
┌───────────────────────┐
│ 3. Presentation Layer │   <-- Parses input, validates types/format,
├───────────────────────┤      formats output, handles HTTP/WS/etc.
│ 2. Validation Layer   │   <-- Performs business-agnostic validation
├───────────────────────┤      and forwards data to the Service layer
│ 1. Service Layer      │   <-- Implements pure business logic (no DB)
├───────────────────────┤      no input validation here
│ 0. Persistent Layer   │   <-- Thin CRUD façade over a database, no
└───────────────────────┘      business logic – base class for next layer
```

### 2.1 Persistent Layer

* **Purpose** – Abstract the data store (SQL, NoSQL, in-memory).
* **Rules**

    * Must expose only CRUD helpers (e.g., `findById`, `save`).
    * May include transaction wrappers or caching logic, provided it remains purely data-focused.
    * **No business logic** – pure persistence.
    * Implemented as an abstract base class; concrete repositories inherit from it.

### 2.2 Service Layer

* **Purpose** – Encapsulate all domain/business rules.
* **Rules**

    * Depends on the Persistent layer for data access.
    * **No input validation** – assumes data is already validated by the Validation layer.

### 2.3 Validation Layer

* **Purpose** – Guard against malformed or malicious input before it reaches business logic.
* **Rules**

    * Performs schema checks, type assertions, range checks, etc.
    * Uses libraries such as `zod`, `joi` or custom validators.

### 2.4 Presentation Layer

* **Purpose** – Translate between external representations (HTTP requests, WebSocket messages) and internal domain objects.
* **Rules**

    * Parses request bodies/params.
    * Calls Validation → Service → Persistent layers in order.
    * Formats responses using consistent JSON schemas (`camelCase`).

> **Dependency Direction Rule:**
> Dependencies may only point *downward* (Presentation → Validation → Service → Persistent).
> Reverse dependencies are strictly prohibited.

---

## 3️⃣ Testing Requirements

| Test Type             | Coverage Target                                                                                                                                   | Notes                                                                                         |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| **Unit Tests**        | 100 % of *all executable logic* (methods, functions) in Service & Validation layers. <br>Empty getters/setters are exempted from coverage counts. | Use Jest/AVA/Mocha for Node/TS; `cargo test` for Rust; `go test` for Go; `pytest` for Python. |
| **Integration Tests** | All public API endpoints and persistence flows.                                                                                                   | Verify end-to-end behavior against a test database or mock store.                             |
| **Branch Coverage**   | ≥ 90 % of all conditional branches.                                                                                                               | Ensures robust logic path validation.                                                         |

*Tests must be deterministic – no reliance on external services unless they’re mocked.*

---

## 4️⃣ LLM (Large Language Model) Usage Policy

LLMs are permitted **only** when the request is *depersonalized* and does not involve proprietary business logic.

| Example                                                                                         | Allowed?                                          |
| ----------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| “Write a 4-layered NestJS module for an entity with fields `id`, `name`, `createdAt`”           | ✅ **Allowed** – purely architectural.             |
| “Write a service that calculates the exact revenue share per user (detailed commercial secret)” | ❌ **Not Allowed** – discloses confidential logic. |

### 4.1 Cloud-Hosted LLMs

* **Limitations** – Cannot be used to generate or reveal any business-critical logic, data, or secrets.
* Any request must first strip personal or proprietary information.
* **Mandatory Manual Review** – Any LLM-generated code must be reviewed and approved by a second developer before merging.

### 4.2 Local (On-Premise) LLMs

* **No formal limitations** – You may use a locally hosted model for any task, including confidential code generation.
* Responsibility for compliance with internal security policies remains with the developer and team lead.
* Developers must maintain an **LLM Usage Log** for auditing, recording:

    * Model used
    * Prompt given
    * Code generated
    * Reviewer who approved it

---

## 5️⃣ Definition of Done (DoD)

A task is considered *Done* when all of the following are satisfied:

1. **Task implemented** – All functional requirements are coded and merged into the target branch.
2. **Tested locally** – Unit tests pass on a local developer machine with the same runtime environment.
3. **Tested on dev** – Integration tests run successfully against the development environment (including any required databases, message queues, etc.).
4. **Unit tests written / updated** – 100 % coverage of all executable logic in Service and Validation layers (excluding trivial getters/setters).
5. **Documentation written / updated** – API docs, README sections, inline comments, or architectural diagrams are updated to reflect new or changed functionality.
6. **Code quality checks** – Linting, formatting, and static analysis tools pass without warnings (`eslint`, `prettier`, `cargo fmt`, `go fmt`).
7. **Security scan** – Dependencies audited and no critical vulnerabilities remain (`npm audit`, `cargo audit`, etc.).
8. **LLM-generated code reviewed** – All LLM outputs are verified and manually approved before merge.

---

## 6️⃣ Summary Checklist

* [ ] Naming follows the table in §1.
* [ ] Architecture respects the layer separation of §2.
* [ ] Persistent layer is a thin CRUD façade.
* [ ] Service layer contains only business logic.
* [ ] Validation layer validates inputs; Presentation layer parses/serializes.
* [ ] Unit tests cover 100 % of executable code (excluding trivial getters/setters).
* [ ] Integration tests exercise all public APIs.
* [ ] LLM usage adheres to the policy in §4 and is manually reviewed.
* [ ] DoD checklist satisfied before marking a task as complete.
* [ ] Code formatted and linted according to project standards.
* [ ] Commits follow Conventional Commits or semantic versioning guidelines.

---

## 7️⃣ Communication & Async Collaboration

* Use **descriptive PR titles** and detailed descriptions.
* **Respond to code reviews** within 24 h if possible.
* Keep **commit messages atomic** and reference issue IDs when applicable.
* Prefer **async documentation-first discussions** (issues, RFCs, ADRs) over synchronous calls.
* Tag urgent blockers with `@channel` or `#urgent` only when necessary.

---

## 8️⃣ Tooling Requirements

| Category                 | Recommended Tools                                                                            |
| ------------------------ | -------------------------------------------------------------------------------------------- |
| **Linting / Formatting** | ESLint + Prettier (TS), `cargo fmt` + `clippy` (Rust), `go fmt`, `black` + `flake8` (Python) |
| **Testing**              | Jest, AVA, Mocha, `cargo test`, `pytest`, `go test`                                          |
| **CI/CD**                | GitHub Actions, GitLab CI, or Drone with pre-merge lint/test pipelines                       |
| **Security**             | `npm audit`, `cargo audit`, `bandit`, `gosec`                                                |
| **Documentation**        | Markdown, `typedoc`, `swagger-ui`, `mkdocs`, or `docusaurus`                                 |

---

## 9️⃣ Performance & Engineering Principles

**Optimization priorities:**

1. **Execution speed** – runtime performance is top priority.
2. **Binary/code size** – reduce memory and binary footprint.
3. **Simplicity** – minimal complexity and clear flow.

**Design Principles (mandatory):**

* **SOLID** – maintain clean architecture and modularity.
* **KISS** – keep implementations straightforward.
* **YAGNI** – don’t build unneeded features.
* **DRY** – avoid duplication.

| Principle | Read More                                                              |
| --------- | ---------------------------------------------------------------------- |
| **SOLID** | [SOLID Principles Explained](https://en.wikipedia.org/wiki/SOLID)      |
| **KISS**  | [Keep It Simple, Stupid](https://en.wikipedia.org/wiki/KISS_principle) |
| **YAGNI** | [You Aren’t Gonna Need It](https://martinfowler.com/bliki/Yagni.html)  |
| **DRY**   | [Don’t Repeat Yourself](https://thevaluable.dev/dry-principle/)        |

**Guidance:**

* Profile before optimizing (`perf`, `pprof`, `cargo flamegraph`).
* Avoid premature optimization; measure impact.
* Complexity that harms runtime or maintainability violates this standard.

---

## 🔧 Runtime Environment Specification

| Component            | Runtime Target                               |
| -------------------- | -------------------------------------------- |
| **Agent**            | Bare OS (non-containerized, minimal runtime) |
| **gRPC / REST APIs** | Alpine or Debian x64 containerized           |
| **Database / Cache** | Alpine or Debian x64 containerized           |

**Read More:** [Docker Official Images](https://hub.docker.com/_/alpine), [Debian Containers](https://hub.docker.com/_/debian)

---

## 🔀 1️⃣0️⃣ GitFlow Workflow

```
main ───────► (production)
   │
   ├─ develop ─► (integration)
   │    ├─ feature/*   (new features)
   │    ├─ bugfix/*    (non-critical fixes)
   │    └─ release/*   (pre-production)
   └─ hotfix/*         (critical production fixes)
```

### Rules:

1. **`main`** – only stable, production-ready code.
2. **`develop`** – ongoing integration branch.
3. **`feature/*`** – for new functionality; merge via PR to `develop`.
4. **`release/*`** – staging branch for pre-release QA.
5. **`hotfix/*`** – emergency fixes branched from and merged into `main`.

**Read More:** [GitFlow Workflow (Atlassian)](https://www.atlassian.com/git/tutorials/comparing-workflows/gitflow-workflow)

---

## ⚙️ 1️⃣1️⃣ CI/CD & Compliance Enforcement

All automated pipelines must:

* Run **lint**, **test**, and **security audit** on every PR.
* Block merges if coverage < 100 % (Service/Validation) or lint fails.
* Require **manual approval** for LLM-generated or modified code.
* Enforce **branch naming rules** (`feature/*`, `hotfix/*`, etc.).
* Generate **docs and changelogs** automatically for merges to `develop` and `main`.
* Ensure LLM-generated code is **reviewed, verified, and manually approved** before merge.

**Read More:** [Continuous Integration Best Practices](https://martinfowler.com/articles/continuousIntegration.html)


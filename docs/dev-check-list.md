# 📝 Quick Dev Checklist – Distributed Asynchronous Team

### 1️⃣ Naming & Style

* [ ] JSON: `camelCase`
* [ ] REST paths: `kebab-case`
* [ ] Node/TS: `camelCase` (variables), `PascalCase` (types/classes)
* [ ] Other languages: idiomatic style internally; exported API follows §1
* [ ] Environment variables: `UPPER_SNAKE_CASE`
* [ ] Database columns: `snake_case`

---

### 2️⃣ Layered Architecture

* [ ] Persistent Layer: CRUD only, no business logic
* [ ] Service Layer: business logic only
* [ ] Validation Layer: validate inputs
* [ ] Presentation Layer: parse requests & format responses
* [ ] Dependencies only point downward: Presentation → Validation → Service → Persistent

---

### 3️⃣ Testing

* [ ] Unit tests: 100 % coverage (Service & Validation)
* [ ] Integration tests: all public APIs & persistence flows
* [ ] Branch coverage ≥ 90 %
* [ ] Tests deterministic; no unmocked external dependencies

---

### 4️⃣ LLM Usage

* [ ] Only depersonalized prompts
* [ ] No proprietary logic in cloud-hosted LLMs
* [ ] **All LLM-generated code labeled in PR**
* [ ] **Mandatory review by second developer** before merge
* [ ] LLM Usage Log maintained: model, prompt, output, reviewer

---

### 5️⃣ Definition of Done (DoD)

* [ ] Task implemented & merged
* [ ] Unit & integration tests pass locally & on dev
* [ ] Documentation updated
* [ ] Code quality checks (lint, formatting) pass
* [ ] Security audit passed
* [ ] LLM-generated code reviewed & approved

---

### 6️⃣ GitFlow

* [ ] `main`: production-ready
* [ ] `develop`: integration
* [ ] `feature/*`: new features → PR to `develop`
* [ ] `release/*`: pre-production QA
* [ ] `hotfix/*`: critical fixes → merge to `main`

---

### 7️⃣ CI/CD

* [ ] Lint, test, security scan pass on PR
* [ ] Coverage ≥ 100 % (Service/Validation)
* [ ] Manual approval for LLM-generated code
* [ ] Branch naming enforced
* [ ] Docs/changelog generated for `develop`/`main` merges

---

### 8️⃣ Performance & Engineering Principles

* [ ] Execution speed prioritized
* [ ] Minimal binary/code size
* [ ] Keep it simple (KISS), no unnecessary features (YAGNI)
* [ ] Maintain modular, DRY, SOLID design
* [ ] Profile before optimizing; avoid premature optimization

---

If you want, I can also **format it as a ready-to-use PR template** with checkboxes that developers can tick before merge.
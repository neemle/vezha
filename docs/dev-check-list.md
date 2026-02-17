# 📝 Quick Dev Checklist – Distributed Asynchronous Team

### Naming & Style

* [ ] JSON: `camelCase`
* [ ] REST paths: `kebab-case`
* [ ] Node/TS: `camelCase` (variables), `PascalCase` (types/classes)
* [ ] Other languages: idiomatic style internally; exported API follows §1
* [ ] Environment variables: `UPPER_SNAKE_CASE`
* [ ] Database columns: `snake_case`

---

### Layered Architecture

* [ ] Persistent Layer: CRUD only, no business logic
* [ ] Service Layer: business logic only
* [ ] Validation Layer: validate inputs
* [ ] Presentation Layer: parse requests & format responses
* [ ] Dependencies only point downward: Presentation → Validation → Service → Persistent

---

### Testing

* [ ] Unit tests: 100% coverage (Service & Validation)
* [ ] Integration tests: all public APIs & persistence flows
* [ ] Branch coverage ≥ 100%
* [ ] Tests deterministic; no unmocked external dependencies

---

### Performance & Engineering Principles

* [ ] Execution speed prioritized
* [ ] Minimal binary/code size
* [ ] Keep it simple (KISS), no unnecessary features (YAGNI)
* [ ] Maintain modular, DRY, SOLID design
* [ ] Profile before optimizing; avoid premature optimization


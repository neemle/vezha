import os, subprocess, sys

base = "/qa/prbase"
br = subprocess.run(["git", "-C", base, "branch", "--show-current"], capture_output=True, text=True).stdout.strip()


def sh(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, shell=isinstance(cmd, str))


def case(name, edits):
    d = f"/qa/pr-x-{name}"
    if not os.path.isdir(d + "/.git"):
        subprocess.run(["git", "clone", "-q", base, d], check=True)
    for path, old, new in edits:
        p = os.path.join(d, path)
        t = open(p).read()
        if old is None:
            t += new
        else:
            assert old in t, (name, path, old)
            t = t.replace(old, new, 1)
        open(p, "w").write(t)
    sh("git add -A rust-backend ci scripts 2>/dev/null; git -c user.email=qa@x -c user.name=qa commit -qm x", d)
    env = dict(os.environ, BASE_REF=f"origin/{br}")
    r = subprocess.run(["bash", "scripts/ci/baseline-guard.sh"], cwd=d, capture_output=True, text=True, env=env)
    lines = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith("  - ") or "baseline-guard:" in l]
    print(f"== {name}: exit={r.returncode}")
    for l in lines[:4]:
        print("  ", l[:230])


A = "ci/arch/architecture.toml"
case("new-crate-entry", [(A, None, '\n[[crate]]\nname = "qa-x"\npath = "rust-backend/crates/qa-x"\nlayer = "backend"\n')])
case("graph-allow-widen", [(A, 'members = ["vezha-adapter-postgres", "vezha-backend"]', 'members = ["vezha-adapter-postgres", "vezha-backend", "vezha-adapter-nats"]')])
case("operator-token", [(A, '"::jsonb"]', '"::jsonb", "::text"]')])
case("library-entry", [(A, '  "rust-backend/crates/vezha-adapter-postgres/src/catalog.rs",\n]\n# S-RAW-0c (QA finding 5)', '  "rust-backend/crates/vezha-adapter-postgres/src/catalog.rs",\n  "rust-backend/crates/vezha-adapter-postgres/src/tx.rs",\n]\n# S-RAW-0c (QA finding 5)')])
case("deny-list-append", [(A, '"pg_logical_*", ', '"pg_logical_*", "qa_extra", ')])
case("inventory-safe", [("ci/sql-lint/inventory.txt", None, "tokio-postgres qa_new_entry safe:reviewed by the author\n")])

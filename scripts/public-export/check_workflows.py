#!/usr/bin/env python3
"""Validator of the GitHub workflow files of the public client repository.

Run through scripts/public-export/check-workflows.sh. Offline, standard library only: it carries
its own reader for the block-style YAML subset the workflows use (no PyYAML needed, no network),
and FAILS CLOSED on anything it cannot read (anchors, aliases, tags, multi-line plain scalars,
non-empty flow maps, tabs, duplicate keys).

Rules (id: what). FAIL fails the run, WARN is reported only.
  Y00  the file cannot be read as the supported YAML subset                                   FAIL
  W01  a `uses:` that is not pinned by a 40-hex commit SHA (docker:// needs @sha256:<64 hex>,
       a local `./` path is refused: its steps would not be scanned), or has no version comment FAIL
  W01c a pinned SHA that no workflow under --known-pins uses (not copied from the private repo) WARN
  W02  trigger pull_request_target or workflow_run                                            FAIL
  W03  top-level `permissions:` missing, not a mapping, `contents: read` missing, or a scope
       that is not read/none (write-all, read-all, `contents: write` ...)                      FAIL
  W04  `secrets.X` (X other than GITHUB_TOKEN) in a workflow with a pull_request trigger, or in a
       job without `environment:`; `secrets: inherit`                                          FAIL
  W05  `${{ expression }}` in a `run:` (or github-script `script:`) that is not on the short list
       of values an outsider cannot influence (github.event.*, head_ref, ref_name, inputs.*,
       steps.*.outputs.* ... all fail: pass them through `env:` and read the shell variable)   FAIL
  W06  a job without `timeout-minutes`                                                         FAIL
  W06s a `run:` step without `timeout-minutes`                                                 WARN
  W07  an actions/checkout step without `persist-credentials: false`                           FAIL
  W08  `runs-on` self-hosted, a larger (paid) runner label, or a matrix value that is not a
       standard free label                                                                      FAIL
  W09  `curl|wget ... | sh|bash` in a `run:`                                                   FAIL
  W10  a pull_request workflow without a top-level `concurrency:`                              FAIL
  W11  `push` trigger next to `pull_request` without `branches` (every PR branch runs twice)   FAIL
  W12  job-level write permission: not allowed in a workflow with a pull_request/schedule/
       workflow_dispatch trigger, only one such job per workflow, and it must (transitively)
       need the job `check-tag`                                                                FAIL
  W13  a `push: tags` workflow without a job `check-tag` that tests $GITHUB_REF_NAME against a
       numeric v<MAJOR>.<MINOR>.<PATCH> pattern                                                FAIL
  QA additions (review findings F-03..F-08):
  W02  also: any trigger outside pull_request, push, schedule, workflow_dispatch (issue_comment ...)  FAIL
  W04  also: secrets['X'] and toJSON(secrets)                                                  FAIL
  W05  also: `${{ env.X }}` in a script when X is set from an outsider's text                  FAIL
  W09  also: `sudo -E bash`, `env A=b sh`, `bash <(curl ...)`, `sh -c "$(curl ...)"`           FAIL
  W12  also: the write job needs `environment:`, no always()/failure()/cancelled() in `if:`
       of it or of a job it needs, no continue-on-error in its chain                           FAIL
  W13  also: the guard holds the anchored pattern, two `exit 1` and a `--is-ancestor` test     FAIL
  W14  a `run:` that writes GITHUB_ENV or GITHUB_PATH, or uses `eval`                          FAIL
  W15  download-artifact with run-id/github-token/repository; rust-cache without a `save-if`
       on a branch ref in a pull_request workflow; `cache-to` in a tag workflow                FAIL
  Second review batch (release drift, gating, signing, DCO):
  W16  `check-tag` must compare the tag with the version in agent/Cargo.toml and publish that version as the
       job output (a tag that differs from the agent version is refused)                           FAIL
  W17  a write job must (transitively) need a job `release-gate` that asks the GitHub API whether the commit
       is on the default branch and whether ci.yml concluded success for it, reading with
       a read-only token; a write job that cannot be reached only through it is "ungated"          FAIL
  W18  signing consistency of a tag workflow: with an enabled `sign*` job it must sit in a protected
       `environment:`, be needed by the write job, and EVERY published vezha-agent binary needs a
       `<binary>.sig` entry in the file list; without one (switched off) the file must carry an
       `UNSIGNED-RELEASE` marker line and list no `.sig` entry                                      FAIL
  W19  a script that exempts Dependabot must test GitHub's verification (`verification.verified`) of the
       committer; an e-mail or name test (`%ae`, `%ce`, `%an`, `%cn`) next to `dependabot` is spoofable  FAIL
  W20  the Linux and macOS build jobs of a tag workflow run scripts/public-export/xsfx-pack.sh (which fails
       closed without a pinned packer): no unpacked binary is shipped silently                      FAIL
  W21  `paths` or `paths-ignore` on pull_request or push (a skipped workflow leaves a required check
       pending: filter inside the workflow)                                                       FAIL
  W22  a workflow with a schedule next to push/pull_request whose concurrency group lacks
       `github.event_name` (the nightly would replace a pending main run)                         FAIL
  Integration additions (review notes):
  W17  also: EVERY job on a path from `check-tag` to the write job needs `release-gate` (reachability over
       the needs graph: one build job without it starts, and spends minutes, on an ungated commit); the
       gate and `check-tag` must run under `set -e` and swallow no failure (`|| true`, `|| echo`, `set +e`)  FAIL
  W13  also: `check-tag` asks the API for the default branch and tests against it (no hardcoded origin/main)   FAIL
  W15  also: `cache-from` in a tag workflow's Docker build (a release build is cold)                           FAIL
  W20  also: the xsfx packing step has no `||`, no `continue-on-error`, no `if:` other than on the matrix
       target, and takes its pin from the workflow `env:` pins                                                  FAIL
  W23  every `action-gh-release` step has `draft: true`                                                        FAIL
  W24  the `ci-result` aggregator: runs on `always()`, needs every other (enabled) job, accepts only
       `success` and `skipped` (no `!=` test: "cancelled" and "failure" must both stop it)                      FAIL
  W25  asset names: the binaries named in the publish step, the artifacts the build jobs upload (name and
       path) and the names the assemble step maps are the same set                                              FAIL
  W26  the `changes` filter: every `git diff --name-*` has `--no-renames` (a rename lists only the new name),
       and no documentation pattern matches a code file (`*.rs`, `Cargo.toml`, `*.proto` ...)                    FAIL
  W27  xsfx pins: with a packing step, `check-tag` has an unconditional preflight step that requires every
       workflow-level `XSFX_SHA256*` pin to be 64-hex, so the first tag run fails in its first minute           FAIL
  I01  number of owner-TODO markers (information)

Output never repeats a secret: workflows hold none. Exit 0 = no FAIL, 1 = FAIL, 2 = usage error.
"""
import os
import re
import sys

# ---------------------------------------------------------------------------------------------
# the YAML subset reader
# ---------------------------------------------------------------------------------------------


MAP_KEY = re.compile(r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s:'"\[\]{}#&*!|>,][^:]*?)\s*:(?:\s+(.*))?$""")


class YamlError(Exception):
    pass


class YDict(dict):
    line = 0


class YList(list):
    line = 0


def strip_comment(s):
    """Remove a trailing ` # comment` that is not inside quotes."""
    out = []
    q = None
    i = 0
    while i < len(s):
        c = s[i]
        if q:
            out.append(c)
            if c == "\\" and q == '"' and i + 1 < len(s):
                out.append(s[i + 1])
                i += 1
            elif c == q:
                if q == "'" and i + 1 < len(s) and s[i + 1] == "'":
                    out.append("'")
                    i += 1
                else:
                    q = None
        else:
            if c in "'\"" and (not out or out[-1] in " [{,:-" or not "".join(out).strip()):
                q = c
                out.append(c)
            elif c == "#" and (not out or out[-1] in " \t"):
                break
            else:
                out.append(c)
        i += 1
    return "".join(out).rstrip()


def unquote(v, n):
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if len(v) >= 2 and v[0] == v[-1] == '"':
        body = v[1:-1]
        return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), body)
    if v[:1] in "'\"":
        raise YamlError("line %d: unterminated or multi-line quoted scalar" % n)
    return v


def split_flow(body, n):
    items, cur, q = [], "", None
    for c in body:
        if q:
            cur += c
            if c == q:
                q = None
        elif c in "'\"":
            q = c
            cur += c
        elif c == ",":
            items.append(cur.strip())
            cur = ""
        elif c in "[]{}":
            raise YamlError("line %d: nested flow collections are not supported" % n)
        else:
            cur += c
    if cur.strip():
        items.append(cur.strip())
    return items


def scalar(v, n):
    v = v.strip()
    if v == "" or v == "~" or v == "null":
        return None
    if v[0] in "&*!":
        raise YamlError("line %d: anchors, aliases and tags are not supported" % n)
    if v[0] == "|" or v[0] == ">":
        raise YamlError("line %d: block scalar indicator in a flow position" % n)
    if v[0] == "[":
        if not v.endswith("]"):
            raise YamlError("line %d: multi-line flow sequence is not supported" % n)
        res = YList()
        res.line = n
        for item in split_flow(v[1:-1], n):
            res.append(unquote(item, n))
        return res
    if v[0] == "{":
        if v != "{}":
            raise YamlError("line %d: a non-empty flow mapping is not supported" % n)
        res = YDict()
        res.line = n
        return res
    return unquote(v, n)


class Reader:
    def __init__(self, text):
        self.raw = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.pos = 0
        if self.raw and self.raw[0].strip() == "---":
            self.pos = 1

    def peek(self):
        """Next significant line as (indent, content, lineno) or None."""
        while self.pos < len(self.raw):
            line = self.raw[self.pos]
            if line.strip() == "" or line.lstrip().startswith("#"):
                self.pos += 1
                continue
            if "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
                raise YamlError("line %d: tab in indentation" % (self.pos + 1))
            body = strip_comment(line)
            if body.strip() == "":
                self.pos += 1
                continue
            indent = len(body) - len(body.lstrip(" "))
            return indent, body.strip(), self.pos + 1
        return None

    def block_scalar(self, header, parent_indent, n):
        style = header[0]
        chomp = "-" if "-" in header[1:] else ("+" if "+" in header[1:] else "")
        lines = []
        ind = None
        while self.pos < len(self.raw):
            line = self.raw[self.pos]
            if line.strip() == "":
                lines.append("")
                self.pos += 1
                continue
            cur = len(line) - len(line.lstrip(" "))
            if cur <= parent_indent:
                break
            if ind is None:
                ind = cur
            if cur < ind:
                break
            lines.append(line[ind:])
            self.pos += 1
        while lines and lines[-1] == "" and chomp != "+":
            lines.pop()
        text = ("\n".join(lines) if style == "|" else " ".join(lines)) + ("" if chomp == "-" else "\n")
        return text

    def parse_node(self, indent):
        nxt = self.peek()
        if nxt is None:
            return None
        cur, content, n = nxt
        if cur < indent:
            return None
        if content.startswith("- ") or content == "-":
            return self.parse_seq(cur)
        return self.parse_map(cur)

    def parse_seq(self, indent):
        res = YList()
        while True:
            nxt = self.peek()
            if nxt is None:
                break
            cur, content, n = nxt
            if cur != indent or not (content.startswith("- ") or content == "-"):
                if cur > indent:
                    raise YamlError("line %d: unexpected indentation inside a sequence" % n)
                break
            if not res:
                res.line = n
            rest = content[1:].lstrip(" ")
            if rest == "":
                self.pos += 1
                item = self.parse_node(indent + 1)
                res.append(item)
                continue
            gap = len(content) - len(rest)
            # rewrite the line so that the item body sits at its own indentation
            self.raw[self.pos] = " " * (indent + gap) + rest
            if rest[0] in "&*!":
                raise YamlError("line %d: anchors, aliases and tags are not supported" % n)
            if MAP_KEY.match(rest):
                item = self.parse_map(indent + gap)
            else:
                self.pos += 1
                if rest[0] in "|>":
                    item = self.block_scalar(rest, indent, n)
                else:
                    item = scalar(rest, n)
                self.reject_continuation(indent, n)
            res.append(item)
        return res

    def reject_continuation(self, indent, n):
        nxt = self.peek()
        if nxt is not None and nxt[0] > indent and not (nxt[1].startswith("- ") or nxt[1] == "-"):
            raise YamlError("line %d: multi-line plain scalars are not supported" % nxt[2])

    def parse_map(self, indent):
        res = YDict()
        res.lines = {}
        while True:
            nxt = self.peek()
            if nxt is None:
                break
            cur, content, n = nxt
            if cur != indent:
                if cur > indent:
                    raise YamlError("line %d: unexpected indentation" % n)
                break
            if content.startswith("- ") or content == "-":
                break
            m = MAP_KEY.match(content)
            if not m:
                raise YamlError("line %d: not a 'key: value' line: %s" % (n, content[:60]))
            key = unquote(m.group(1), n)
            val = (m.group(2) or "").strip()
            if key in res:
                raise YamlError("line %d: duplicate key '%s'" % (n, key))
            if not res:
                res.line = n
            res.lines[key] = n
            self.pos += 1
            if val == "":
                nxt2 = self.peek()
                if nxt2 is not None and (nxt2[0] > indent or (nxt2[0] == indent and (nxt2[1].startswith("- ") or nxt2[1] == "-"))):
                    res[key] = self.parse_node(indent if nxt2[0] == indent else indent + 1)
                else:
                    res[key] = None
            elif val[0] in "|>":
                res[key] = self.block_scalar(val, indent, n)
            else:
                res[key] = scalar(val, n)
                self.reject_continuation(indent, n)
        return res


def load_yaml(text):
    rd = Reader(text)
    doc = rd.parse_node(0)
    if rd.peek() is not None:
        raise YamlError("line %d: unparsed content" % rd.peek()[2])
    if not isinstance(doc, dict):
        raise YamlError("the document is not a mapping")
    return doc


# ---------------------------------------------------------------------------------------------
# the rules
# ---------------------------------------------------------------------------------------------

SHA_PIN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[^@\s]+)?@[0-9a-f]{40}$")
DOCKER_PIN = re.compile(r"^docker://\S+@sha256:[0-9a-f]{64}$")
USES_LINE = re.compile(r"""^\s*(?:-\s+)?uses:\s*["']?([^\s"'#]+)["']?\s*(#\s*(.*))?$""")
EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)
SAFE_EXPR = [
    re.compile(r"^matrix\.[A-Za-z0-9_-]+$"),
    re.compile(r"^runner\.[A-Za-z_]+$"),
    re.compile(r"^env\.[A-Za-z_][A-Za-z0-9_]*$"),
    re.compile(r"^github\.(run_id|run_number|run_attempt|sha|repository|workspace|event_name)$"),
    re.compile(r"^job\.status$"),
]
FREE_RUNNERS = re.compile(
    r"^(ubuntu-(latest|22\.04|24\.04)|windows-(latest|2022|2025)|macos-(latest|14|15|26|15-intel)|ubuntu-24\.04-arm|ubuntu-22\.04-arm|windows-11-arm)$"
)
WRITE_EVENTS = {"pull_request", "pull_request_target", "schedule", "workflow_dispatch"}
# the only triggers a public workflow may have (QA F-04: issue_comment, pull_request_review*, issues, ...
# run with the base repository's token and are the classic way to get outside text into a privileged run)
ALLOWED_EVENTS = {"pull_request", "push", "schedule", "workflow_dispatch"}
# a secret read as secrets.X, secrets['X'] or as the whole context (toJSON(secrets), (secrets))
SECRET_REF = re.compile(r"""\bsecrets(?:\.([A-Za-z0-9_]+)|\s*\[\s*['"]([A-Za-z0-9_]+)['"]\s*\])""")
SECRET_ALL = re.compile(r"\(\s*secrets\s*\)|\bsecrets\s*\[\s*[^'\"\s]")
# a download of `curl | sh` shape: pipe into a shell (also `sudo -E bash`, `env X=1 sh`), or a process substitution
CURL_PIPE = re.compile(r"\b(curl|wget)\b[^\n]*\|\s*(sudo(\s+-\S+)*\s+)?(env\s+(\S+=\S*\s+)*)?(ba|z|da|k)?sh\b")
CURL_SUBST = re.compile(r"\b(ba|z|da|k)?sh\b[^\n]*(<\(\s*|\$\(\s*|`\s*)(curl|wget)\b")
# writes that carry text into later steps: GITHUB_ENV, GITHUB_PATH; and eval of a variable
ENV_WRITE = re.compile(r"GITHUB_(ENV|PATH)\b")
EVAL_CMD = re.compile(r"(^|[;&|(]|\s)eval\s")
GUARD_REGEX = r'^v[0-9]+\.[0-9]+\.[0-9]+$'
NEVER_AFTER_FAILURE = re.compile(r"\b(always|failure|cancelled)\s*\(")


class Findings:
    def __init__(self):
        self.items = []

    def add(self, sev, rule, where, msg):
        self.items.append((sev, rule, where, msg))

    def fails(self):
        return [f for f in self.items if f[0] == "FAIL"]


def as_list(v):
    if v is None:
        return []
    return list(v) if isinstance(v, list) else [v]


def triggers_of(doc):
    on = doc.get("on")
    if on is None and "true" in doc:  # tolerate a mis-parsed `on`
        on = doc["true"]
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {str(x): None for x in on}
    if isinstance(on, dict):
        return dict(on)
    return {}


def walk_strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from walk_strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk_strings(v)


def tainted_env(doc):
    """Names of env variables (workflow, job or step level) whose value holds an expression that is not on the
    short safe list: github.event.*, head_ref, inputs.* ... Two passes, so `A: ${{ env.B }}` follows B."""
    pairs = []

    def visit(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "env" and isinstance(v, dict):
                    for ek, ev in v.items():
                        if isinstance(ev, str):
                            pairs.append((ek, ev))
                visit(v)
        elif isinstance(node, list):
            for v in node:
                visit(v)

    visit(doc)
    tainted = set()
    for _ in range(2):
        for ek, ev in pairs:
            for m in EXPR.finditer(ev):
                e = m.group(1).strip()
                em = re.match(r"^env\.([A-Za-z_][A-Za-z0-9_]*)$", e)
                if (em and em.group(1) in tainted) or (not em and not any(p.match(e) for p in SAFE_EXPR) and not re.match(r"^secrets\.", e) and not re.match(r"^github\.(token|event\.pull_request\.(base|head)\.sha)$", e)):
                    tainted.add(ek)
    return tainted


def check_doc(name, text, doc, known_pins, out):
    triggers = triggers_of(doc)
    events = set(triggers)
    has_pr = bool(events & {"pull_request", "pull_request_target"})

    # W02
    for ev in ("pull_request_target", "workflow_run"):
        if ev in events:
            out.add("FAIL", "W02", name, "trigger %s is forbidden (it runs with the base repository's token and secrets on outside code)" % ev)

    for ev in sorted(events - ALLOWED_EVENTS - {"pull_request_target", "workflow_run"}):
        out.add("FAIL", "W02", name, "trigger %s is not on the allow-list (pull_request, push, schedule, workflow_dispatch): it runs with the base repository's token on text an outsider writes" % ev)

    # env names that carry an outsider's text (github.event.*, head_ref, inputs ...): `${{ env.NAME }}` in a
    # script is then an injection as well (QA F-03)
    tainted = tainted_env(doc)

    # W03 top-level permissions
    perms = doc.get("permissions")
    if not isinstance(perms, dict) or not perms:
        out.add("FAIL", "W03", name, "top-level `permissions:` is missing or not a mapping (set `contents: read`)")
    else:
        if perms.get("contents") != "read":
            out.add("FAIL", "W03", name, "top-level permissions must contain `contents: read`")
        for scope, val in perms.items():
            if val not in ("read", "none"):
                out.add("FAIL", "W03", name, "top-level permission `%s: %s` is not read/none" % (scope, val))

    # W10, W11
    if has_pr and not doc.get("concurrency"):
        out.add("FAIL", "W10", name, "a pull_request workflow needs a top-level `concurrency:` (cancel superseded runs)")
    if has_pr and "push" in events:
        push = triggers.get("push")
        branches = as_list(push.get("branches")) if isinstance(push, dict) else []
        if not branches or any("*" in str(b) for b in branches):
            out.add("FAIL", "W11", name, "`push` next to `pull_request` must list explicit `branches` (no `**`): else every PR branch runs twice")

    # W21, W22
    for ev in ("pull_request", "push"):
        evv = triggers.get(ev)
        if isinstance(evv, dict) and any(k in evv for k in ("paths", "paths-ignore")):
            out.add("FAIL", "W21", name, "`paths`/`paths-ignore` on %s: a skipped workflow leaves a required check pending forever (filter inside the workflow instead, and require one aggregate job)" % ev)
    conc = doc.get("concurrency")
    cgroup = str(conc.get("group", "")) if isinstance(conc, dict) else str(conc or "")
    if "schedule" in events and (events & {"pull_request", "push"}) and "github.event_name" not in cgroup:
        out.add("FAIL", "W22", name, "the concurrency group must contain `github.event_name`: the nightly schedule shares the ref of main and would replace a pending main run")

    for key, val in doc.items():
        if key == "jobs":
            continue
        for s in walk_strings(val):
            for m in SECRET_REF.finditer(s):
                if (m.group(1) or m.group(2)) != "GITHUB_TOKEN":
                    out.add("FAIL", "W04", name, "secret %s referenced at workflow level (outside a job with an environment)" % (m.group(1) or m.group(2)))
            if SECRET_ALL.search(s):
                out.add("FAIL", "W04", name, "the whole `secrets` context (toJSON(secrets), a dynamic index) is referenced at workflow level")

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        out.add("FAIL", "Y00", name, "no jobs")
        return
    writers = []
    for jname, job in jobs.items():
        where = "%s job %s" % (name, jname)
        if not isinstance(job, dict):
            out.add("FAIL", "Y00", where, "job is not a mapping")
            continue
        reusable = "uses" in job
        # W01 on job-level uses
        if reusable:
            check_pin(where, str(job["uses"]), out)
        # W06
        if not reusable:
            tm = job.get("timeout-minutes")
            if tm is None or not re.match(r"^[0-9]+$", str(tm)) or int(str(tm)) < 1 or int(str(tm)) > 360:
                out.add("FAIL", "W06", where, "`timeout-minutes` is missing or not 1..360")
        # W08
        ro = job.get("runs-on")
        labels = []
        if isinstance(ro, dict) or isinstance(ro, list):
            out.add("FAIL", "W08", where, "runs-on must be one standard label (no group/labels/self-hosted list)")
        elif ro is not None:
            m = re.match(r"^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$", str(ro))
            if m:
                strat = job.get("strategy") or {}
                matrix = strat.get("matrix") if isinstance(strat, dict) else None
                inc = as_list(matrix.get("include")) if isinstance(matrix, dict) else []
                labels = [str(i.get(m.group(1))) for i in inc if isinstance(i, dict)]
                if isinstance(matrix, dict) and m.group(1) in matrix:
                    labels += [str(x) for x in as_list(matrix[m.group(1)])]
                if not labels:
                    out.add("FAIL", "W08", where, "runs-on matrix value `%s` is not resolvable here" % m.group(1))
            else:
                labels = [str(ro)]
        for lab in labels:
            if "self-hosted" in lab or not FREE_RUNNERS.match(lab):
                out.add("FAIL", "W08", where, "runner `%s` is self-hosted, larger (paid) or unknown: only standard free labels" % lab)
        # job-level permissions / W12
        jp = job.get("permissions")
        if isinstance(jp, dict) and any(v == "write" for v in jp.values()):
            writers.append(jname)
            if events & WRITE_EVENTS:
                out.add("FAIL", "W12", where, "write permission in a workflow that also runs on %s" % ", ".join(sorted(events & WRITE_EVENTS)))
        elif isinstance(jp, str) and jp not in ("read-all", "none"):
            out.add("FAIL", "W12", where, "job permissions `%s` too broad" % jp)
        # W04 environment
        if str(job.get("environment") or "") == "" and "secrets" in job and job["secrets"] == "inherit":
            out.add("FAIL", "W04", where, "`secrets: inherit` is forbidden")
        for s in walk_strings(job):
            for m in SECRET_REF.finditer(s):
                sname = m.group(1) or m.group(2)
                if sname == "GITHUB_TOKEN":
                    continue
                if has_pr:
                    out.add("FAIL", "W04", where, "secret %s referenced in a workflow with a pull_request trigger" % sname)
                elif not job.get("environment"):
                    out.add("FAIL", "W04", where, "secret %s referenced in a job without `environment:` (use a protected environment)" % sname)
            if SECRET_ALL.search(s):
                out.add("FAIL", "W04", where, "the whole `secrets` context (toJSON(secrets), a dynamic index) is referenced: name each secret")
        # steps
        for idx, step in enumerate(as_list(job.get("steps"))):
            if not isinstance(step, dict):
                out.add("FAIL", "Y00", where, "step %d is not a mapping" % (idx + 1))
                continue
            sw = "%s step %d%s" % (where, idx + 1, (" (%s)" % step["name"]) if step.get("name") else "")
            uses = step.get("uses")
            if uses is not None:
                check_pin(sw, str(uses), out)
                if str(uses).startswith("actions/checkout@"):
                    w = step.get("with")
                    if not isinstance(w, dict) or str(w.get("persist-credentials")) != "false":
                        out.add("FAIL", "W07", sw, "actions/checkout without `persist-credentials: false`")
            run = step.get("run")
            scripts = []
            if run is not None:
                scripts.append(str(run))
                if step.get("timeout-minutes") is None:
                    out.add("WARN", "W06s", sw, "run step without `timeout-minutes`")
                if CURL_PIPE.search(str(run)) or CURL_SUBST.search(str(run)):
                    out.add("FAIL", "W09", sw, "downloads and pipes into a shell")
                if ENV_WRITE.search(str(run)):
                    out.add("FAIL", "W14", sw, "writes GITHUB_ENV or GITHUB_PATH: text from one step would steer every later step (use GITHUB_OUTPUT and read it through env:)")
                if EVAL_CMD.search(str(run)):
                    out.add("FAIL", "W14", sw, "`eval` in a script: an untrusted value passed through env: becomes code again")
                if "dependabot" in str(run).lower():
                    if "verification.verified" not in str(run) or ".committer.login" not in str(run):
                        out.add("FAIL", "W19", sw, "a Dependabot exemption must test the committer login AND GitHub's `verification.verified` of the commit (API field), not text in the commit")
                    for ln in str(run).split("\n"):
                        if "dependabot" in ln.lower() and re.search(r"%[ac][enEN]\b|noreply", ln):
                            out.add("FAIL", "W19", sw, "a Dependabot exemption by author/committer name or e-mail is spoofable (anyone can write it into a commit): `%s`" % ln.strip()[:80])
            if uses is not None and str(uses).startswith("actions/download-artifact@"):
                w = step.get("with")
                if isinstance(w, dict) and any(k in w for k in ("run-id", "github-token", "repository")):
                    out.add("FAIL", "W15", sw, "download-artifact reads another run or repository (run-id, github-token, repository): artifacts cross the trust boundary only inside one run")
            if uses is not None and str(uses).startswith("Swatinem/rust-cache@") and has_pr:
                w = step.get("with")
                if not isinstance(w, dict) or "refs/heads/" not in str(w.get("save-if", "")):
                    out.add("FAIL", "W15", sw, "rust-cache in a pull_request workflow without `save-if` on a branch ref: a pull request would write the cache that main restores")
            if uses is not None and str(uses).startswith("docker/build-push-action@") and isinstance(triggers.get("push"), dict) and triggers["push"].get("tags") is not None:
                w = step.get("with")
                if isinstance(w, dict) and w.get("cache-to"):
                    out.add("FAIL", "W15", sw, "a tag workflow writes a build cache (cache-to): the release only reads it")
                if isinstance(w, dict) and w.get("cache-from"):
                    out.add("FAIL", "W15", sw, "a tag workflow restores a build cache (cache-from): a release build is cold, a cache written by a pull request must not decide what ships")
            if uses is not None and str(uses).startswith("actions/github-script@"):
                w = step.get("with")
                if isinstance(w, dict) and w.get("script"):
                    scripts.append(str(w["script"]))
            for sc in scripts:
                for m in EXPR.finditer(sc):
                    e = m.group(1).strip()
                    em = re.match(r"^env\.([A-Za-z_][A-Za-z0-9_]*)$", e)
                    if em and em.group(1) in tainted:
                        out.add("FAIL", "W05", sw, "expression `${{ %s }}` inside a script: env %s is set from an outsider's text; read the shell variable $%s instead" % (e, em.group(1), em.group(1)))
                    elif not any(p.match(e) for p in SAFE_EXPR):
                        out.add("FAIL", "W05", sw, "expression `${{ %s }}` inside a script: pass it through `env:` and read the shell variable" % e)

    # W12 single writer, needs check-tag; W13 tag guard
    if len(writers) > 1:
        out.add("FAIL", "W12", name, "more than one job with write permission: %s" % ", ".join(writers))
    for w in writers:
        if "check-tag" not in closure(jobs, w):
            out.add("FAIL", "W12", "%s job %s" % (name, w), "a job with write permission must (transitively) need the job `check-tag`")
        wj = jobs[w]
        if not wj.get("environment"):
            out.add("FAIL", "W12", "%s job %s" % (name, w), "a job with write permission must run in a protected `environment:` (required reviewer)")
        if NEVER_AFTER_FAILURE.search(str(wj.get("if") or "")):
            out.add("FAIL", "W12", "%s job %s" % (name, w), "the write job must not use always()/failure()/cancelled() in `if:`: it would run after a failed build")
        for dep in sorted(closure(jobs, w) | {w}):
            dj = jobs.get(dep)
            if isinstance(dj, dict) and str(dj.get("continue-on-error")).lower() == "true":
                out.add("FAIL", "W12", "%s job %s" % (name, dep), "continue-on-error in the chain of the write job: a failed build would not stop the release")
            if dep != w and isinstance(dj, dict) and NEVER_AFTER_FAILURE.search(str(dj.get("if") or "")):
                out.add("FAIL", "W12", "%s job %s" % (name, dep), "always()/failure()/cancelled() in `if:` of a job in the chain of the write job: it runs after a failed build")
    push = triggers.get("push")
    if isinstance(push, dict) and push.get("tags") is not None:
        ct = jobs.get("check-tag")
        body = "\n".join(str(s.get("run", "")) for s in as_list(ct.get("steps")) if isinstance(s, dict)) if isinstance(ct, dict) else ""
        if not (ct and "GITHUB_REF_NAME" in body and re.search(r"\[0-9\]", body)):
            out.add("FAIL", "W13", name, "a tag-triggered workflow needs job `check-tag` testing $GITHUB_REF_NAME against a numeric vMAJOR.MINOR.PATCH pattern")
        elif GUARD_REGEX not in body or len(re.findall(r"(^|\n)\s*exit 1\b", body)) < 2 or "--is-ancestor" not in body:
            # QA F-05: the text check above was satisfied by a comment; the guard must carry the full anchored
            # pattern, must really exit 1, and must test that the tag is on the default branch
            out.add("FAIL", "W13", name, "`check-tag` must contain the anchored pattern %s, an `exit 1`, and a `merge-base --is-ancestor` test against the default branch" % GUARD_REGEX)
        else:
            cbody = code_lines(body)
            if "origin/main" in cbody or "default_branch" not in cbody or "GH_TOKEN" not in str(ct.get("env", "")) + cbody:
                out.add("FAIL", "W13", name, "`check-tag` must test the tag against the default branch asked of the API (`gh api repos/$REPO --jq .default_branch`, GH_TOKEN from the job token), not a hardcoded origin/main: `release-gate` uses the default branch too")
            for st in as_list(ct.get("steps")):
                sr = code_lines(st.get("run", "")) if isinstance(st, dict) and st.get("run") else ""
                if sr and (not SET_E.search(sr) or SWALLOW.search(sr)):
                    out.add("FAIL", "W13", "%s step %s" % (name, st.get("name", "?")), "every script of `check-tag` must run under `set -e` and swallow no failure (`|| true`, `|| echo`, `set +e`)")
        if push.get("branches") is not None:
            out.add("FAIL", "W13", name, "a tag-triggered `push` must not also list branches")
        check_release(name, text, jobs, writers, ct, body, out, doc.get("env") if isinstance(doc.get("env"), dict) else None)
    else:
        for w in writers:
            check_gate(name, jobs, w, out)
    check_release_steps(name, jobs, out)
    check_ci_result(name, jobs, out)
    check_changes_filter(name, jobs, out)
    # W01c is raised in check_pin through known_pins
    return


# a script that turns a failure into a pass: `|| true`, `|| :`, `|| echo ...`, `set +e`
SWALLOW = re.compile(r"\|\|\s*(true\b|:(\s|$)|echo\b|printf\b|exit\s+0\b)|\bset\s+\+e\b")
# `set -e`, `set -eu`, `set -euo pipefail`
SET_E = re.compile(r"(^|\n)\s*set\s+-[A-Za-z]*e[A-Za-z]*(\s|$)")


def code_lines(text):
    """The script without whole-line comments."""
    return "\n".join(ln for ln in str(text).split("\n") if not ln.lstrip().startswith("#"))


def is_off(job):
    return re.sub(r"\s+", "", str(job.get("if") or "")) in ("${{false}}", "false")


def check_release_steps(name, jobs, out):
    """W23: a release step publishes a DRAFT, always."""
    for jname, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for idx, step in enumerate(as_list(job.get("steps"))):
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("softprops/action-gh-release@"):
                w = step.get("with")
                if not isinstance(w, dict) or str(w.get("draft")).strip().lower() != "true":
                    out.add("FAIL", "W23", "%s job %s step %d" % (name, jname, idx + 1), "the release step must have `draft: true` (a missing or false value publishes the release before the owner has looked at it)")


def check_ci_result(name, jobs, out):
    """W24: the one aggregate check the owner makes required."""
    agg = jobs.get("ci-result")
    if not isinstance(agg, dict):
        return
    where = "%s job ci-result" % name
    if "always(" not in str(agg.get("if") or ""):
        out.add("FAIL", "W24", where, "`ci-result` must run on `always()`: else a failed needed job skips it, and a skipped required check counts as passed")
    needs = set(str(x) for x in as_list(agg.get("needs")))
    missing = sorted(j for j, jv in jobs.items() if j != "ci-result" and isinstance(jv, dict) and not is_off(jv) and j not in needs)
    if missing:
        out.add("FAIL", "W24", where, "`ci-result` does not need every job (missing: %s): that job could fail and the required check would stay green" % ", ".join(missing))
    body = job_runs(agg) + "\n" + "\n".join(str(v) for v in walk_strings(agg.get("env")))
    if '.result == "success"' not in body or '"skipped"' not in body:
        out.add("FAIL", "W24", where, "`ci-result` must accept exactly `success` or `skipped` of every needed job (`.result == \"success\" or .result == \"skipped\"`)")
    if "!=" in job_runs(agg):
        out.add("FAIL", "W24", where, "`ci-result` must not test with `!=` (`!= \"failure\"` lets a cancelled or never-started job pass): list the accepted results instead")


# paths a documentation-only filter must NEVER treat as documentation
CODE_SAMPLES = ["agent/src/main.rs", "src/lib.rs", "main.rs", "build.rs", "Cargo.toml", "agent/Cargo.lock", "proto/vezha/v1/a.proto",
                "docker/Dockerfile.agent-linux", ".github/workflows/ci.yml", "scripts/ci/x.sh", "ci/RUST_VERSION", "agent/clippy.toml", "rust-toolchain.toml"]


def check_changes_filter(name, jobs, out):
    """W26: the `changes` filter sees renames as delete + add, and never calls code documentation."""
    import fnmatch
    for jname, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for idx, step in enumerate(as_list(job.get("steps"))):
            run = str(step.get("run", "")) if isinstance(step, dict) else ""
            sw = "%s job %s step %d" % (name, jname, idx + 1)
            for ln in code_lines(run).split("\n"):
                if re.search(r"\bgit\b.*\bdiff\b.*--name-(only|status)", ln) and "--no-renames" not in ln:
                    out.add("FAIL", "W26", sw, "`git diff --name-only` without `--no-renames`: a rename lists only the NEW name, so `a/main.rs` renamed to `notes.md` would look like a documentation change")
        if jname == "changes":
            pats = []
            for step in as_list(job.get("steps")):
                run = str(step.get("run", "")) if isinstance(step, dict) else ""
                for ln in code_lines(run).split("\n"):
                    m = re.match(r"^\s*([^()\n]*?)\)\s*;;\s*$", ln)
                    if m:
                        pats += [p.strip() for p in m.group(1).split("|") if p.strip()]
            if not pats:
                out.add("FAIL", "W26", "%s job changes" % name, "the documentation patterns of the filter (`pattern) ;;`) cannot be read")
            for p in pats:
                hit = [s for s in CODE_SAMPLES if fnmatch.fnmatchcase(s, p)]
                if hit:
                    out.add("FAIL", "W26", "%s job changes" % name, "the documentation pattern `%s` matches code (%s): a code change would skip the jobs" % (p, hit[0]))


def job_runs(job):
    """The text of every `run:` of a job, joined."""
    if not isinstance(job, dict):
        return ""
    return "\n".join(str(s.get("run", "")) for s in as_list(job.get("steps")) if isinstance(s, dict))


def check_gate(name, jobs, writer, out):
    """W17: the write job is reachable only through a `release-gate` job that really asks the API."""
    where = "%s job %s" % (name, writer)
    # reachability over the needs graph: every job on a path from check-tag to the write job must itself need the
    # gate, or it starts (and builds for minutes) on a commit nobody has checked. `needs` is a conjunction, so a
    # job is gated exactly when release-gate is among its transitive needs.
    exempt = {"release-gate", "check-tag", writer} | closure(jobs, "check-tag") | closure(jobs, "release-gate")
    for j in sorted(closure(jobs, writer) - exempt):
        if "release-gate" not in closure(jobs, j):
            out.add("FAIL", "W17", "%s job %s" % (name, j), "this job is on a path from `check-tag` to the write job but does not (transitively) need `release-gate`: it would run before the gate has checked the commit")
    if "release-gate" not in closure(jobs, writer):
        out.add("FAIL", "W17", where, "the write job must (transitively) need the job `release-gate` (commit on the default branch and a successful CI run for it)")
        return
    gate = jobs.get("release-gate")
    gbody = job_runs(gate)
    if not SET_E.search(gbody) or SWALLOW.search(code_lines(gbody)):
        out.add("FAIL", "W17", "%s job release-gate" % name, "the gate must run under `set -e` and swallow no failure (`|| true`, `|| echo`, `set +e`): an API call that errors must stop the release")
    wants = ["/compare/", "actions/workflows/ci.yml/runs", "head_sha=", '.conclusion == "success"']
    missing = [w for w in wants if w not in gbody]
    if missing or len(re.findall(r"(^|\n)\s*exit 1\b", gbody)) < 2 or "GH_TOKEN" not in str(gate.get("env", "")) + gbody:
        out.add("FAIL", "W17", "%s job release-gate" % name, "the gate must read the default-branch compare status and the ci.yml runs of the commit (missing: %s), `exit 1` on both, with GH_TOKEN from the job token" % (", ".join(missing) or "an exit 1 or GH_TOKEN"))
    gp = gate.get("permissions")
    if isinstance(gp, dict) and any(v == "write" for v in gp.values()):
        out.add("FAIL", "W17", "%s job release-gate" % name, "the gate reads only: no write permission")


def publish_files(job):
    """The lines of the `files:` list of every step of a job (softprops/action-gh-release)."""
    res = []
    if not isinstance(job, dict):
        return res
    for s in as_list(job.get("steps")):
        w = s.get("with") if isinstance(s, dict) else None
        if isinstance(w, dict) and w.get("files"):
            res += [ln.strip() for ln in str(w["files"]).split("\n") if ln.strip()]
    return res


def check_release(name, text, jobs, writers, ct, ctbody, out, doc_env=None):
    # W16: the tag equals the agent version, and the job publishes it
    if not (re.search(r"agent/Cargo\.toml", ctbody)
            and re.search(r'\$\{GITHUB_REF_NAME#v\}"\s*!=\s*"\$[A-Za-z_]+"', ctbody)
            and "GITHUB_OUTPUT" in ctbody
            and len(re.findall(r"(^|\n)\s*exit 1\b", ctbody)) >= 3):
        out.add("FAIL", "W16", name, "`check-tag` must compare the tag (without v) with the version of agent/Cargo.toml, `exit 1` on a mismatch, and write the version to GITHUB_OUTPUT")
    # W17: gating
    for w in writers:
        check_gate(name, jobs, w, out)
    # W18: signing consistency
    sign_jobs = [j for j in jobs if str(j).startswith("sign")]
    enabled = [j for j in sign_jobs if re.sub(r"\s+", "", str(jobs[j].get("if") or "")) not in ("${{false}}", "false")]
    marker = re.search(r"^#\s*UNSIGNED-RELEASE\b", text, re.M) is not None
    for w in writers:
        files = publish_files(jobs.get(w))
        binaries = [f for f in files if os.path.basename(f).startswith("vezha-agent-") and not f.endswith(".sig")]
        sigs = set(f for f in files if f.endswith(".sig"))
        where = "%s job %s" % (name, w)
        if enabled:
            if marker:
                out.add("FAIL", "W18", name, "signing is enabled but the file still carries the UNSIGNED-RELEASE marker")
            for j in enabled:
                if not jobs[j].get("environment"):
                    out.add("FAIL", "W18", "%s job %s" % (name, j), "the signing job must run in a protected `environment:`")
                if j not in closure(jobs, w):
                    out.add("FAIL", "W18", where, "the write job must need the enabled signing job `%s`: else it publishes before the signatures exist" % j)
            for b in binaries:
                if b + ".sig" not in sigs:
                    out.add("FAIL", "W18", where, "signing is enabled but `%s` has no `%s.sig` entry in the published files" % (b, b))
        else:
            if not marker:
                out.add("FAIL", "W18", name, "no enabled signing job and no `# UNSIGNED-RELEASE` marker line: an unsigned release must say so")
            if sigs:
                out.add("FAIL", "W18", where, "signing is off but the file list names `.sig` files (the draft would fail on the missing files, or claim a signature it does not have)")
    # W20: xsfx packing on the Linux and macOS jobs, fail closed
    for j in ("build-linux", "build-native"):
        if "scripts/public-export/xsfx-pack.sh" not in job_runs(jobs.get(j)):
            out.add("FAIL", "W20", "%s job %s" % (name, j), "the job must run scripts/public-export/xsfx-pack.sh (packing, failing closed without a pinned packer): no unpacked binary is shipped silently")
    packing = False
    for j, job in jobs.items():
        for idx, st in enumerate(as_list(job.get("steps")) if isinstance(job, dict) else []):
            if not (isinstance(st, dict) and "scripts/public-export/xsfx-pack.sh" in str(st.get("run", ""))):
                continue
            packing = True
            sw = "%s job %s step %d" % (name, j, idx + 1)
            if "||" in code_lines(st.get("run", "")) or SWALLOW.search(code_lines(st.get("run", ""))):
                out.add("FAIL", "W20", sw, "the packing step swallows a failure (`||`): a failed pack would ship the unpacked binary")
            if str(st.get("continue-on-error")).lower() == "true":
                out.add("FAIL", "W20", sw, "continue-on-error on the packing step: a failed pack would ship the unpacked binary")
            if st.get("if") is not None and "matrix.xsfx_target" not in str(st.get("if")):
                out.add("FAIL", "W20", sw, "the packing step is conditional on something other than the matrix packing target: it could be skipped silently")
            env = st.get("env")
            pin = str(env.get("XSFX_SHA256", "")) if isinstance(env, dict) else ""
            if not re.search(r"\$\{\{\s*env[.\[]", pin):
                out.add("FAIL", "W27", sw, "XSFX_SHA256 of the packing step must come from the workflow-level pins (`${{ env.XSFX_SHA256_... }}`) that `check-tag` checks in its first minute, not from a literal")
    # W27: the preflight of the pins in check-tag
    if packing:
        top = [k for k in (doc_env or {}) if str(k).startswith("XSFX_SHA256")]
        ctj = jobs.get("check-tag")
        if not top:
            out.add("FAIL", "W27", name, "a packing step exists but the workflow-level `env:` holds no `XSFX_SHA256_*` pin")
        pre = ""
        for st in as_list(ctj.get("steps")) if isinstance(ctj, dict) else []:
            if isinstance(st, dict) and st.get("run") and st.get("if") is None and str(st.get("continue-on-error")).lower() != "true":
                if all(k in str(st["run"]) for k in top) and "exit" in str(st["run"]) and "{64}" in str(st["run"]):
                    pre = str(st["run"])
        if top and not pre:
            out.add("FAIL", "W27", "%s job check-tag" % name, "`check-tag` needs an unconditional step that requires every pin (%s) to be 64 hex characters and exits non-zero otherwise: without it the first tag run builds for minutes before it fails at the packing step" % ", ".join(sorted(top)))
        elif pre and (not SET_E.search(pre) or SWALLOW.search(code_lines(pre))):
            out.add("FAIL", "W27", "%s job check-tag" % name, "the pin preflight must run under `set -e` and swallow nothing")
    check_assets(name, jobs, writers, out)


def check_assets(name, jobs, writers, out):
    """W25: the binaries named in the publish step, uploaded by the build jobs and mapped by the assemble step are one set."""
    uploaded = set()
    for j, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for st in as_list(job.get("steps")):
            if not (isinstance(st, dict) and str(st.get("uses", "")).startswith("actions/upload-artifact@")):
                continue
            w = st.get("with") if isinstance(st.get("with"), dict) else {}
            nm, path = str(w.get("name", "")), str(w.get("path", ""))
            m = re.match(r"^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$", nm)
            if m:
                strat = job.get("strategy") if isinstance(job.get("strategy"), dict) else {}
                mat = strat.get("matrix") if isinstance(strat.get("matrix"), dict) else {}
                vals = [str(i.get(m.group(1))) for i in as_list(mat.get("include")) if isinstance(i, dict)]
                vals = [v for v in vals if v.startswith("vezha-agent-")]
                uploaded |= set(vals)
                if path != nm:
                    out.add("FAIL", "W25", "%s job %s" % (name, j), "the artifact `name` (%s) and `path` (%s) differ: the upload would carry another file than the one it names" % (nm, path))
            elif nm.startswith("vezha-agent-"):
                uploaded.add(nm)
                if path != nm:
                    out.add("FAIL", "W25", "%s job %s" % (name, j), "the artifact name `%s` and its path `%s` differ: the upload would carry another file than the one it names" % (nm, path))
    for w in writers:
        pubs = set(os.path.basename(f) for f in publish_files(jobs.get(w)) if os.path.basename(f).startswith("vezha-agent-") and not f.endswith(".sig"))
        where = "%s job %s" % (name, w)
        for b in sorted(pubs - uploaded):
            out.add("FAIL", "W25", where, "the publish step names `%s`, which no build job uploads (an asset-name typo: `fail_on_unmatched_files` would stop the release at the very end)" % b)
        for b in sorted(uploaded - pubs):
            out.add("FAIL", "W25", where, "a build job uploads `%s` but the publish step does not list it: a built platform would be missing from the release" % b)
        for jn, jb in jobs.items():
            body = job_runs(jb)
            mapped = set(re.findall(r'"(vezha-agent-[A-Za-z0-9._-]+)"', body))
            if mapped:
                for b in sorted(mapped ^ pubs):
                    out.add("FAIL", "W25", "%s job %s" % (name, jn), "the asset name `%s` is spelled differently in this script and in the publish list (mapped here: %s)" % (b, ", ".join(sorted(mapped))))
            mc = re.search(r'wc -l\)"\s*=\s*([0-9]+)', body)
            if mc and int(mc.group(1)) != len(pubs):
                out.add("FAIL", "W25", "%s job %s" % (name, jn), "the script expects %s agent binaries but the publish list has %d" % (mc.group(1), len(pubs)))


def closure(jobs, start):
    seen, todo = set(), [start]
    while todo:
        j = todo.pop()
        job = jobs.get(j)
        if not isinstance(job, dict):
            continue
        for n in as_list(job.get("needs")):
            if n not in seen:
                seen.add(n)
                todo.append(n)
    return seen


KNOWN = {"pins": None}


def check_pin(where, uses, out):
    if uses.startswith("./") or uses.startswith("../"):
        out.add("FAIL", "W01", where, "local action/workflow `%s` is refused in the public workflows (its steps would not be scanned)" % uses)
    elif uses.startswith("docker://"):
        if not DOCKER_PIN.match(uses):
            out.add("FAIL", "W01", where, "docker image `%s` is not pinned by @sha256 digest" % uses)
    elif not SHA_PIN.match(uses):
        out.add("FAIL", "W01", where, "`uses: %s` is not pinned by a 40-hex commit SHA" % uses)
    elif KNOWN["pins"] is not None and uses not in KNOWN["pins"]:
        out.add("WARN", "W01c", where, "pin `%s` is not used by any workflow of the private repository: re-verify it (scripts/ci/verify-action-pins.sh)" % uses)


def check_comments(name, text, out):
    """W01 (comment part): every pinned uses: line carries `# <version>` (a text check: YAML drops comments)."""
    for n, line in enumerate(text.replace("\r", "").split("\n"), 1):
        m = USES_LINE.match(line)
        if not m or "@" not in m.group(1) or m.group(1).startswith("docker://"):
            continue
        c = (m.group(3) or "").strip()
        if not re.match(r"^(v[0-9]|master\b|main\b)", c):
            out.add("FAIL", "W01", "%s:%d" % (name, n), "pinned `uses:` without a trailing `# <version>` comment (e.g. `# v4.4.0 (v4), 2026-07-16`)")


def collect_known_pins(directory):
    pins = set()
    if not directory or not os.path.isdir(directory):
        return None
    for fn in sorted(os.listdir(directory)):
        if fn.endswith((".yml", ".yaml")):
            with open(os.path.join(directory, fn), encoding="utf-8") as fh:
                for line in fh:
                    m = USES_LINE.match(line.rstrip("\n").rstrip("\r"))
                    if m and SHA_PIN.match(m.group(1)):
                        pins.add(m.group(1))
    return pins or None


def main(argv):
    wdir = None
    known = None
    quiet = False
    args = list(argv)
    while args:
        a = args.pop(0)
        if a == "--workflows" and args:
            wdir = args.pop(0)
        elif a == "--known-pins" and args:
            known = args.pop(0)
        elif a == "-q":
            quiet = True
        else:
            sys.stderr.write("usage: check_workflows.py --workflows DIR [--known-pins DIR] [-q]\n")
            return 2
    if not wdir or not os.path.isdir(wdir):
        sys.stderr.write("check-workflows: workflow directory not found: %s\n" % wdir)
        return 2
    files = sorted(f for f in os.listdir(wdir) if f.endswith((".yml", ".yaml")))
    if not files:
        sys.stderr.write("check-workflows: no *.yml in %s (nothing was checked)\n" % wdir)
        return 2
    KNOWN["pins"] = collect_known_pins(known)
    out = Findings()
    todo = 0
    for fn in files:
        path = os.path.join(wdir, fn)
        with open(path, encoding="utf-8", newline="") as fh:
            text = fh.read()
        todo += len(re.findall(r"TODO\(owner\)", text))
        try:
            doc = load_yaml(text)
        except YamlError as e:
            out.add("FAIL", "Y00", fn, str(e))
            continue
        check_comments(fn, text, out)
        check_doc(fn, text, doc, KNOWN["pins"], out)
    if not quiet:
        for sev, rule, where, msg in out.items:
            print("%-5s %-4s %s: %s" % (sev, rule, where, msg))
    nf = len(out.fails())
    nw = len(out.items) - nf
    print("check-workflows: %d file(s), %d FAIL, %d WARN, %d owner-TODO marker(s)" % (len(files), nf, nw, todo))
    print("RESULT: %s" % ("FAIL" if nf else "PASS"))
    return 1 if nf else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

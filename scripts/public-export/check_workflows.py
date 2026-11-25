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


def check_doc(name, text, doc, known_pins, out):
    triggers = triggers_of(doc)
    events = set(triggers)
    has_pr = bool(events & {"pull_request", "pull_request_target"})

    # W02
    for ev in ("pull_request_target", "workflow_run"):
        if ev in events:
            out.add("FAIL", "W02", name, "trigger %s is forbidden (it runs with the base repository's token and secrets on outside code)" % ev)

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

    for key, val in doc.items():
        if key == "jobs":
            continue
        for s in walk_strings(val):
            for m in re.finditer(r"secrets\.([A-Za-z0-9_]+)", s):
                if m.group(1) != "GITHUB_TOKEN":
                    out.add("FAIL", "W04", name, "secret %s referenced at workflow level (outside a job with an environment)" % m.group(1))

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
            for m in re.finditer(r"secrets\.([A-Za-z0-9_]+)", s):
                if m.group(1) == "GITHUB_TOKEN":
                    continue
                if has_pr:
                    out.add("FAIL", "W04", where, "secret %s referenced in a workflow with a pull_request trigger" % m.group(1))
                elif not job.get("environment"):
                    out.add("FAIL", "W04", where, "secret %s referenced in a job without `environment:` (use a protected environment)" % m.group(1))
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
                if re.search(r"(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", str(run)):
                    out.add("FAIL", "W09", sw, "downloads and pipes into a shell")
            if uses is not None and str(uses).startswith("actions/github-script@"):
                w = step.get("with")
                if isinstance(w, dict) and w.get("script"):
                    scripts.append(str(w["script"]))
            for sc in scripts:
                for m in EXPR.finditer(sc):
                    e = m.group(1).strip()
                    if not any(p.match(e) for p in SAFE_EXPR):
                        out.add("FAIL", "W05", sw, "expression `${{ %s }}` inside a script: pass it through `env:` and read the shell variable" % e)

    # W12 single writer, needs check-tag; W13 tag guard
    if len(writers) > 1:
        out.add("FAIL", "W12", name, "more than one job with write permission: %s" % ", ".join(writers))
    for w in writers:
        if "check-tag" not in closure(jobs, w):
            out.add("FAIL", "W12", "%s job %s" % (name, w), "a job with write permission must (transitively) need the job `check-tag`")
    push = triggers.get("push")
    if isinstance(push, dict) and push.get("tags") is not None:
        ct = jobs.get("check-tag")
        body = "\n".join(str(s.get("run", "")) for s in as_list(ct.get("steps")) if isinstance(s, dict)) if isinstance(ct, dict) else ""
        if not (ct and "GITHUB_REF_NAME" in body and re.search(r"\[0-9\]", body)):
            out.add("FAIL", "W13", name, "a tag-triggered workflow needs job `check-tag` testing $GITHUB_REF_NAME against a numeric vMAJOR.MINOR.PATCH pattern")
        if push.get("branches") is not None:
            out.add("FAIL", "W13", name, "a tag-triggered `push` must not also list branches")
    # W01c is raised in check_pin through known_pins
    return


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

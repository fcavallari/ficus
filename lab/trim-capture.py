#!/usr/bin/env python3
"""Trims an eslogger capture to what one sample's process tree did.

    lab/trim-capture.py CAPTURE MARKER OUT

Keeps every line whose emitting process, fork child or exec target belongs to the tree of a process that ran a program whose
path contains MARKER, with the processes that started it, the processes that wrote or copied a file whose path mentions
MARKER (the unzip that dropped the sample), and every launch-item event (a handful, and the persistence rules read them
whoever emitted them). Everything else, the rest of the guest's background noise, is left out. The kept events are
renumbered 1, 2, 3… in global_seq_num (their order is unchanged): left as they were, the numbers of the removed events would show
in Ficus as events the recorder dropped, which they were not. Prints the sizes.

A lab capture is 7 to 50 MB, nearly all of it a macOS guest going about its business; the trimmed copy is what the bundled
samples are made of (lab/make-samples.sh). Ficus gives the same findings on it for the sample's own processes, which
test/lab-trim.test.ts checks on a small capture. Nothing is read but CAPTURE, and nothing is run.
"""
import gzip
import json
import sys

if len(sys.argv) != 4:
    sys.exit("usage: trim-capture.py CAPTURE MARKER OUT")
src, marker, out = sys.argv[1], sys.argv[2], sys.argv[3]
if marker == "":
    sys.exit("trim-capture.py: MARKER is empty, which would keep everything")


def tok(p):
    t = (p or {}).get("audit_token") or {}
    return (t.get("pid"), t.get("pidversion"))


lines = []
for raw in open(src, "r", encoding="utf-8"):
    raw = raw.rstrip("\n")
    if not raw:
        continue
    try:
        lines.append((raw, json.loads(raw)))
    except ValueError:
        pass  # an unreadable line says nothing about the tree

children = {}   # parent token -> child tokens, from fork events
parent_of = {}  # token -> parent token, from the process objects
roots = set()
for raw, o in lines:
    ev = o.get("event", {})
    pr = o.get("process", {})
    parent_of[tok(pr)] = tok({"audit_token": pr.get("parent_audit_token")})
    if "fork" in ev:
        children.setdefault(tok(pr), set()).add(tok(ev["fork"].get("child")))
    if "exec" in ev:
        t = ev["exec"].get("target", {})
        parent_of[tok(t)] = tok({"audit_token": t.get("parent_audit_token")})
        if marker in (t.get("executable", {}).get("path") or ""):
            roots.add(tok(t))
    if marker in (pr.get("executable", {}).get("path") or ""):
        roots.add(tok(pr))

keep = set(roots)
stack = list(roots)
while stack:
    cur = stack.pop()
    for c in children.get(cur, ()):
        if c not in keep:
            keep.add(c)
            stack.append(c)
# Descendants by the parent link in the process objects too: a child whose fork event is missing.
changed = True
while changed:
    changed = False
    for t, p in parent_of.items():
        if p in keep and t not in keep:
            keep.add(t)
            changed = True
# The processes that started the roots.
ancestors = set()
for r in roots:
    cur = parent_of.get(r)
    n = 0
    while cur and cur not in ancestors and n < 20 and cur != (None, None):
        ancestors.add(cur)
        cur = parent_of.get(cur)
        n += 1
keep |= ancestors

# Whatever wrote, renamed or copied a file the marker names, and a few of its own ancestors.
for raw, o in lines:
    ev = o.get("event", {})
    for k in ("create", "rename", "clone", "copyfile", "write"):
        if k in ev and marker in json.dumps(ev[k]):
            keep.add(tok(o.get("process")))
            cur = parent_of.get(tok(o.get("process")))
            n = 0
            while cur and cur != (None, None) and cur not in keep and n < 6:
                keep.add(cur)
                cur = parent_of.get(cur)
                n += 1

kept = []
for raw, o in lines:
    ev = o.get("event", {})
    pr = o.get("process", {})
    ok = tok(pr) in keep
    if "fork" in ev and tok(ev["fork"].get("child")) in keep:
        ok = True
    if "exec" in ev and tok(ev["exec"].get("target")) in keep:
        ok = True
    if "btm_launch_item_add" in ev or "btm_launch_item_remove" in ev:
        ok = True
    if ok:
        kept.append(o)

for n, o in enumerate(kept, start=1):
    if "global_seq_num" in o:
        o["global_seq_num"] = n
text = [json.dumps(o, ensure_ascii=False, separators=(",", ":")) for o in kept]
body = ("\n".join(text) + "\n").encode("utf-8") if text else b""
with open(out, "wb") as f:
    f.write(body)
print(f"{len(lines)} lines -> {len(kept)}; {sum(len(r) for r, _ in lines) / 1e6:.1f} MB -> {len(body) / 1e3:.0f} KB "
      f"({len(gzip.compress(body, 9)) / 1e3:.0f} KB gzipped); {len(keep)} processes kept")

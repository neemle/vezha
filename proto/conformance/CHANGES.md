# Changed frames

The bytes of a frame in this directory are evidence of what an agent in the field sends or accepts. Adding a frame is
free; CHANGING or REMOVING an existing one is a wire change (old agents and old servers still hold the old bytes), so it
needs three things in one change:

1. a new value in `proto/CONTRACT_VERSION` (the contract moved: say it as such),
2. one row in the table below: the frame, the contract version it moved to, and the reason,
3. the new bytes (re-recorded by the server implementation, which also rewrites `pins.txt`).

`scripts/ci/check-conformance-changes.sh` (run by the pull-request job `wire-frames` and by the repository guards)
compares the directory with the base of the change (the merge base with the main branch, else, on a complete history, the
previous commit) and fails when an existing frame changed or disappeared without 1 and 2. A frame that was added needs no
row. The rows live in this file, so deleting the whole directory cannot be accounted for and always fails.

| Frame (file name without `.frame.hex`) | Contract version | Reason |
|---|---|---|

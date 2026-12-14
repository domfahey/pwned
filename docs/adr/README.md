# Architecture Decision Records

Short records of decisions that are not obvious from the code and are likely to be questioned
again. Each one says what was decided, why, and what it costs.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-fail-closed-on-damaged-baselines.md) | A damaged baseline that a run needs stops the run | Accepted |
| [0002](0002-exclusive-rename-and-publication-locks.md) | Exclusive rename with a locked fallback; the monitor lock waits | Accepted |
| [0003](0003-loose-dependency-floors.md) | Keep dependency minimums loose; bump only the lockfile | Accepted |
| [0004](0004-tests-never-touch-os-secret-stores.md) | Tests never touch real OS secret stores | Accepted |

## Writing one

Write an ADR when a change sets or reverses a rule in
[ARCHITECTURE.md](https://github.com/domfahey/pwned/blob/main/ARCHITECTURE.md), or when a reviewer
has flagged deliberate behavior as a bug. Don't write one for decisions nobody questions.

Copy this outline into `NNNN-short-title.md`, numbered in order:

```markdown
# NNNN. Title

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD

## Context
What forces the decision. Facts, not advocacy.

## Decision
What we do, in one or two paragraphs.

## Consequences
What gets better, what gets worse, and what to watch for.
```

Don't edit an accepted ADR to change its decision. Write a new one that supersedes it.

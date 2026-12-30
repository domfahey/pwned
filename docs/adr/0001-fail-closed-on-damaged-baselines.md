# 0001. A damaged baseline that a run needs stops the run

- Status: Accepted
- Date: 2026-12-14

## Context

`pwned monitor` decides what is new by comparing each result with saved baselines. One email can
have several baselines: one per breach filter, shared paste and stealer-log files, the unfiltered
full check, and files left by older versions. During migration, a category can come from the
newest file that holds it.

A baseline can be damaged: truncated by a crash, edited by hand, or written by another tool. When
that file is the one a run would use, there are two options:

- Skip it and use an older file, or treat the category as empty. Alerts the older file already
  covered are sent again. Worse, a breach that was resolved and has now come back can be
  suppressed, because the older file still lists it.
- Stop with an error.

A monitoring tool that quietly drops an alert is worse than one that refuses to run.

## Decision

If a file the run needs is damaged, the run raises `BaselineError` and writes nothing. This
covers:

- the newest candidate for a category, or a tie for newest
- the unfiltered full-check file, when a filtered target relies on its `active_breaches`

Files that cannot change the result are skipped, even if damaged. These include files superseded by
a newer file for every needed category, and scopes whose stealer-log setting rules them out.

Tests pin this down: `test_account_migration_reads_only_required_snapshots`,
`test_invalid_full_check_cannot_silently_hide_filtered_alerts`, and
`test_account_migration_skips_damaged_log_disabled_scope`.

## Consequences

- No alert is lost to a damaged file.
- One bad file stops every target in the run until someone deletes or repairs it. The error names
  the file, for invalid JSON and for shape errors ("must be a JSON object") alike. An error whose
  message names its file sets `BaselineError.path`. `baseline_file_errors` adds the name to any
  error without one. It never searches the message, because a file name or alias can match any
  part of it.
- Reviewers may read this as a bug. Point them here.

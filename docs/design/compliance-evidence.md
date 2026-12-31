# Design: compliance evidence report

- Status: Partly built. `audit --evidence` saves records ([format](../vault-auditing.md#evidence-records-evidence-dir)). The report and `monitor` records are not built yet.
- Date: 2026-12-30

## Summary

Add a dated record of each breached-password audit, and a report that summarizes the records for a period. An auditor could then see when checks ran, what they covered, what failed and what they found.

The report would **support** a control that an organization already describes in its own policy. It would not show that the organization complies with NIST SP 800-63B, PCI DSS or SOC 2, and it must say so on every page.

Two existing numbers must not be used as evidence as they stand. See [What must be fixed first](#what-must-be-fixed-first).

## What pwned can and cannot show

| Claim | Can pwned support it? |
|---|---|
| "We check stored passwords against known breaches" | Yes, with a dated record of each `audit`, its scope and its failures |
| "We do this regularly" | Yes, if the records cover the period. The report lists the gaps |
| "We watch for our addresses in new breaches" | Yes, from `monitor`. This is about email addresses, not passwords |
| "Our login system rejects breached passwords" | No. The validators and `pwned serve` do this check, but keep no record of it. A test of the live system is better evidence |
| "Affected passwords were changed" | No. A later audit can show fewer findings, not who changed what |
| "Every account was covered" | No. pwned knows only what it was given |

## Which requirements this supports

| Requirement | What it asks for | What the report adds |
|---|---|---|
| NIST SP 800-63B-4, 3.1.1.2 (blocklist) | Verifiers "SHALL compare the prospective secret against a blocklist" when a password is set or changed | **Indirect.** An audit checks passwords after they are set. Few findings suggest the blocklist works, but do not prove it |
| NIST SP 800-63B-4, 3.1.1.2 (compromise) | Verifiers "SHALL force a change if there is evidence that the authenticator has been compromised" | **Partial.** A finding can be the trigger. The forced change needs other evidence |
| PCI DSS 4.0.1, 8.6.3 | Change application and system account passwords periodically, and "upon suspicion or confirmation of compromise" | **Partial.** The same: the trigger, not the change |
| PCI DSS 4.0.1, 8.3.6 and 8.3.8 | Password complexity, and guidance to users | **Guidance only.** Comparing passwords to a list of bad ones appears as good practice, not as a requirement |
| SOC 2 CC6.1 | Logical access controls over protected information | **Supporting**, if the organization lists breached-password checks as one of its controls |
| SOC 2 CC7.1 | Procedures to detect susceptibility to newly discovered vulnerabilities | **Supporting**, on the same condition |

**Do not claim:**

- **PCI DSS 8.3.9 and 8.3.10.1.** They allow a 90-day password change to be replaced by analyzing the security posture of accounts in real time. A periodic audit is not that.
- **PCI DSS 10.5.1.** Its 12-month retention rule is about audit logs of system activity. It is a sensible guide for keeping these records, but the records do not satisfy it.
- **Any SOC 2 criterion on its own.** SOC 2 does not require breached-password checks. The auditor tests the controls the organization describes.
- **A NIST duty to recheck stored passwords.** 800-63B-4 has no such rule that we could find.

## What must be fixed first

1. **Failed lookups were counted as checked (fixed after v0.9.0).** `monitor` stored the number of *configured* accounts and domains. Failures are now counted separately. For runs recorded by v0.9.0 or earlier the failed counts are unknown (`NULL`), so the report must not present their checked counts as evidence.
2. **"Remediation rate" does not measure remediation.** An exposure is marked resolved when HIBP stops returning it. In the same test, a breach that disappeared from the results gave a rate of 100%. Nobody had changed a password. The report must call this "no longer reported" and leave the rate out.
3. **Reports carry no date, version or scope.** `AuditSummary` and `MonitorReport` do not say when they were made, by which version, or what they covered. Evidence records now add these for `audit`.

## Proposed design

**Recording.** `audit` and `monitor` get `--evidence DIR` and `--evidence-scope TEXT`. Each run writes one small JSON file to the directory, including runs that fail partway. The scope is a label the user chooses, such as "Production AD".

A record holds:

- the record format version, the pwned version and the command
- start and finish times in UTC
- the scope label and source type
- the password data used: the online service, or an offline file with its modification date
- the threshold and which checks were on
- counts: entries, checked, failed, rejected and found, by kind of finding
- how the run ended

It never holds passwords, hashes, email addresses, usernames, entry names or file paths. A test must check this for every source.

**Reporting.** `pwned evidence-report DIR --from DATE --to DATE` reads the records and prints Markdown, HTML or JSON:

1. The period, the scopes, and how many runs completed, were incomplete or failed
2. A table of runs with their dates and counts
3. The longest gap between complete runs for each scope
4. How the number of findings changed over time
5. The requirement table above, with its limits, and the statement that this is not proof of compliance

A damaged or unknown record stops the report with an error that names the file, as for baselines ([ADR 0001](../adr/0001-fail-closed-on-damaged-baselines.md)). A missing period is shown as a gap, never skipped.

**Not included:** tracking whether each account was fixed. That needs an identifier for each account in the records, which would make them sensitive.

## Decisions for you

| Question | Recommendation | Why |
|---|---|---|
| Which formats? | Markdown, HTML and JSON | pwned already has all three, and HTML prints to PDF |
| How long to keep records? | pwned never deletes them. The docs suggest at least 12 months, or the audit period if longer | Deleting evidence should be a deliberate act |
| Should records be signed? | Not in the first version | Whoever runs pwned could sign false records too. Storage that prevents changes, or signed CI artifacts, gives an auditor more |
| Should `monitor` be included? | Yes, in its own section | It shows monitoring of addresses. Mixing it with password checks would mislead |
| Should the report name requirements? | Yes, with the limits next to each one | Without the limits, the table would be read as a claim of compliance |

## Order of work

1. Fix the count of failed lookups in `monitor` history. Done.
2. Add evidence records to `audit`. Done.
3. Add `evidence-report`.
4. Add records to `monitor`.

Each step is useful alone and would be its own PR. Before step 3, someone who works with auditors should read the requirement table. It was written from the texts below, not from audit experience.

## Sources

- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), final, July 2025. Quotes checked against the published text.
- PCI DSS v4.0.1, June 2024, from the [PCI SSC document library](https://www.pcisecuritystandards.org/document_library/). Quotes checked against a copy hosted by a university. Get the official copy before relying on them.
- [2017 Trust Services Criteria with revised points of focus (2022)](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022). The AICPA original was not read. The wording was checked only as quoted in a published SOC 2 report, so confirm it against the original.

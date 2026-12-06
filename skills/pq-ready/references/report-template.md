# Report template

Write the report to `PQ-READINESS.md` at the repository root unless the user
prefers another path. Keep it factual. Every "done" item needs evidence.
Never call the result "quantum-safe" or "compliant".

```markdown
# Post-quantum readiness: <project>

Date: <YYYY-MM-DD>. Prepared with the pq-ready skill. This is a migration
record, not an audit or certification.

## Scope
- Repository and commit: <repo>@<sha>
- Hosts checked live (named by the owner): <list or "none">
- Data that matters most and how long it must stay secret: <...>
- Out of scope: <...>

## Summary
<Three to five sentences: where things stand, what changed, what is next.>

## Changes made
| # | Change | Why (finding) | Evidence |
|---|---|---|---|
| 1 | <e.g. go.mod go line 1.22 -> 1.25> | go.version-old, go.mod:3 | tests pass; scanner baseline shows it gone; probe output below |

## Still classical, and why
| Item | Location | Tier | Reason it stays for now | Next step | Owner |
|---|---|---|---|---|---|

## Outside this repository
| System | What we know | What to ask or check | Owner |
|---|---|---|---|
| <load balancer / CDN / KMS / VPN / mail / partner API> | | | |

## Could not check
<Copy the scanner's "could not check" list with what is needed to decide each item.>

## Evidence
<Commands and trimmed output: test runs, scanner summaries before and after,
probe results with date and time. Note that probe results reflect one moment
from one network location.>

## Next steps
1. <...>

## Inventory files
- Scanner JSON: <path>
- CycloneDX CBOM: <path>
```

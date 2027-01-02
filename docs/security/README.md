# Security reviews

Every security review of Hilait is here, also those that found nothing, with every problem that was found: what it was, how serious, which versions had it, and how it was repaired.

A problem in a released version is described here as soon as the repair is out. Until then, this page only says that there is one, so that nobody can use the description against people who cannot update yet. No finding is left out for good.

| Date | Reviewed | Problems found | Still open |
| --- | --- | --- | --- |
| [2 January 2027](2027-01-02-version-1.4.0.md) | A simpler Hilait in 1.4.0 | 9 repaired: 7 Medium and 2 Low, three of them also in released versions. The last two repairs were tested, but not reviewed again | 1 High and 3 Medium, and smaller ones. None is less safe than in 1.3.5 |
| [2 January 2027](2027-01-02-version-1.3.5.md) | Approving without dead ends in 1.3.5 | 16, only in this change: 11 repaired, 5 Low open | Older problems, repairs planned, and smaller limits |
| [2 January 2027](2027-01-02-version-1.3.4.md) | Commands for approval in 1.3.4 | 6: three High, all repaired | One older problem, repair planned, and smaller limits |
| [1 January 2027](2027-01-01-version-1.3.3.md) | Phone decisions in 1.3.3 | None confirmed in this change | Device notification privacy and existing limits |
| [31 December 2026](2026-12-31-version-1.3.2.md) | Saved sudo passwords in 1.3.2 | A stale password after a wait, fixed | Remote account rights still apply |
| [31 December 2026](2026-12-31-version-1.3.1.md) | Account confirmation in 1.3.1 | High, passkey check missing in 1.3.0, repaired | Review existing approvals and alternate addresses |
| [31 December 2026](2026-12-31-version-1.3.0.md) | Named accounts in 1.3.0 | One permission change issue fixed before publication | Previously documented limits |
| [30 December 2026](2026-12-30-version-1.2.0.md) | Settings navigation for 1.2.0 | None in this change | Previously documented limits |
| [30 December 2026](2026-12-30-version-1.1.1.md) | Test fixture repair for 1.1.1 | None in this change | Previously documented limits |
| [24 December 2026](2026-12-24-version-0.1.71.md) | All of Hilait 0.1.71, before the first public version | 14, and smaller ones | 1, and parts of 3 others. The review says which, and the documentation describes the limits |

How Hilait protects secrets, and what it cannot protect against, is in [CREDENTIAL_SECURITY.md](../CREDENTIAL_SECURITY.md).

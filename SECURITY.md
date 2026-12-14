# Security Policy & Responsible Research Rules

## 1. Strict Operational Boundaries
GC-EXCHANGE is a defensive and academic security research programme. All work conducted in this repository and its associated laboratory MUST obey these hard boundaries:
- **Zero Real Funds**: Never connect laboratory code to mainnet wallets, live exchange accounts, or real financial assets.
- **Zero Real Credentials or PII**: Never store, process, or commit live API keys, real private keys, customer records, or proprietary non-public exchange data.
- **Zero Unauthorized Testing**: Never probe, fuzz, or attack live exchange infrastructure outside an explicit written authorization or published bug-bounty / Vulnerability Disclosure Program (VDP) scope.
- **Isolated Synthetic Lab Only**: All fault injection, race-condition testing, double-spend simulation, and threshold-signing attacks execute strictly inside isolated local containers with synthetic keys and synthetic ledger balances.

## 2. Handling Private Findings (`findings-private/`)
- Active bug-bounty drafts, unpatched vulnerability PoCs, vendor correspondence, and embargoed evidence MUST be stored **only** in the local `findings-private/` directory.
- `findings-private/` is explicitly listed in `.gitignore` and MUST NEVER be staged, force-added (`git add -f`), or pushed to the public `GoodCryptographers/GC-Exchange` repository.
- Before every `git push`, verify with `git status --ignored` that no files from `findings-private/` or secret artifacts (`*.key`, `*.pem`, `.env*`) are tracked.

## 3. Coordinated Vulnerability Disclosure (CVD)
When a vulnerability is discovered in an open-source library or an authorized target:
1. Document the issue using [reports/VULNERABILITY_REPORT_TEMPLATE.md](reports/VULNERABILITY_REPORT_TEMPLATE.md).
2. Submit through the project's official security contact (e.g., GitHub Security Advisories, `SECURITY.md`, Immunefi, HackerOne, Bugcrowd, or vendor PSIRT).
3. Follow standard coordinated disclosure timelines (default 90 days, or the target program's published policy) before publishing any public writeup in `publications/`.
4. Never demand payment outside established bounty programs or threaten public release.

## 4. Reporting Security Issues in GC-Exchange Itself
Although `GC-Exchange` is a synthetic research laboratory and not production exchange software, if you identify a security issue in our tooling, supply chain, or documentation (for example, an accidental secret leak or unsafe default in a harness):
- Open a private GitHub Security Advisory on `GoodCryptographers/GC-Exchange`, or contact maintainer `deeptechteach-eng` directly.
- Do not publicly disclose leaked credentials or embargoed third-party findings in public GitHub issues.

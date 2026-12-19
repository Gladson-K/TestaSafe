# Safety & Scope — read this before building or selling anything

**What this product is:** a defensive security-validation and firewall-policy-assurance tool for organizations testing environments they own or are explicitly contracted to test.

**What this product is not, and will never include:**
- Working exploits, malware, or weaponized payloads
- Tools to break into, access, or disrupt systems the operator doesn't own or isn't authorized to test
- Any capability aimed at real third-party infrastructure (banks, card networks, the internet at large)

**How the technical design enforces this:**
- "Attack scenarios" run only against a **local, sandboxed mock environment** shipped with the product (synthetic services, synthetic traffic, synthetic logs) — see `src/sentinelvault/scenarios/`. There is no network-attack engine and no code path that sends traffic to an external host.
- Firewall assurance works by **statically parsing exported rule files** (e.g. a saved config), never by connecting to or modifying a live firewall, router, or production device.
- Every report includes an "Authorization & Scope" section the user fills in (what was tested, who authorized it, what date range) — this is what auditors and the research base (Picus, NetSPI) point to as the actual deliverable: evidence of *authorized* testing, not raw attack capability.

**Why this is still a complete, sellable product:** the commercial product category (BAS: Picus, Cymulate, AttackIQ, SafeBreach) is valued precisely because it *simulates* adversary behavior safely and non-destructively against environments the customer owns — (cite index="36-1">Picus explicitly markets non-destructive, production-safe attack simulations to ensure business continuity</cite>. This scaffold follows that same model: realistic *scenario logic and scoring*, backed by a safe synthetic target, not real offensive tooling.

**If you later connect this to a real staging environment:** that integration (an "agent" that observes your real EDR/SIEM/firewall logs and reports whether a simulated scenario was detected) is normal in this product category, but it is a significant v2+ engineering and legal effort (data handling, authorization workflow, least-privilege credentials) that is out of scope for this scaffold and should be built with your security and legal teams, not assumed from a template.

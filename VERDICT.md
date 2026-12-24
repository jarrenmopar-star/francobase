# FrancoBase: An Honest 4 out of 10

**And the six things standing between 4 and 10.**

Tested December 16, 2026 by Perplexity Computer against the live instance, the published repository, and the npm package. Every claim below is reproducible from a terminal. We built FrancoBase, which is exactly why we should be the first to grade it honestly.

This is the corrected publication of that verdict: stale-cache findings are identified, fixes shipped after the test are marked, and the remaining gaps are left standing. The score is the score at test time; a retest is pending now that the first two fixes are in.

## What genuinely surprised us

We installed the official `@supabase/supabase-js` client and pointed it at the live instance, expecting to find the compatibility claim was aspirational. It is not. Anonymous sign-in returned a session, `getUser` resolved, `storage.listBuckets` returned four real buckets, and PostgREST returned correct error shapes. The compatibility story is real at the client level.

Semantic search is real vector search, not keyword matching dressed up as AI. The query "dog playing outside" returns a note about a corgi sprinting across wet grass chasing a tennis ball at 0.611 cosine similarity. Those two sentences share no meaningful keywords. Auto-embedding on write is therefore working end to end, which is the harder half of the feature.

Security fundamentals hold up better than the maturity would suggest. A forged `service_role` JWT was rejected with `JWSInvalidSignature`, so token verification is not stubbed. The read-only dashboard demo does not hand out a service key and hope you behave: it calls `/demo/session`, which returns an anon-role token carrying a `demo: true` claim that expires in one hour. Read-only is enforced by role, not by honor system. That is the correct design and it deserves saying plainly.

Underneath, the stack is what it claims to be. The compose file runs `pgvector/pgvector:pg16`. The live API reports PostgREST 12.2.3, which matches the binary pinned in the Dockerfile exactly. Google and GitHub OAuth redirect to real configured providers. GraphQL, Edge Functions, MCP, passkeys, branching, and phone OTP all exist and answer with auth errors rather than 404s.

## The finding that mattered most

At test time, the live demo did not prove the release you would download.

The health endpoint reported version 1.0.0 while the repository shipped 1.6.0. The demo's storage buckets were created December 7, 8, and 14; the repository was created December 15. The demo was running a parallel build that predated the open-source code.

That was the single most important thing to fix, because it undermined every other verification. When a visitor clicked the demo button and then read the README, they were looking at two different codebases and had no way to know it.

The version drift was not confined to the demo. npm sat at 1.5.0 while the repo tagged 1.6.0. The npm README still said "no phone OTP" and "no branching yet," which the 1.6.0 release title directly contradicted. The installer cloned unpinned `main`, so two installs a week apart could differ.

Two other audit findings were stale-cache errors. The interactive semantic-search playground on [francobase.html](https://wantprompt.com/francobase.html) and the FrancoBase section in [llms.txt](https://wantprompt.com/llms.txt) were already live when the audit ran; the current landing also lists GraphQL and Google/GitHub OAuth plainly.

Understating is safer than overstating, but documentation that disagrees with itself reads as unmaintained, and unmaintained is the one impression an infrastructure project cannot afford.

### Correction status

- `/health` now reports **1.6.1** (Dec 20 security-hardening release; the alignment fixes below shipped in 1.6.0, and 1.6.1 adds the GraphQL/CBOR/SSRF/installer fixes with regression tests). Score unchanged pending independent retest.
- npm latest is **1.6.0**.
- The `npx francobase` installer clones the pinned **`v1.6.0`** tag.
- The README demo-tools link and honest-gaps section now match v1.6.0, including which hosted activations are still pending.

## Security notes, in proportion

Most of what we probed held. One thing did not.

Bucket listing requires an authenticated user; it is not available to a completely unauthenticated request. Anonymous sign-in can create such a user, however, and `listBuckets` then discloses bucket names and public/private flags: `public`, `private`, `market`, and `drops`. No files were readable and object listings came back empty, so this is metadata disclosure rather than a breach. But `access-control-allow-origin: *` is set on every surface including storage, and combined with bucket enumeration it is more surface than a demo needs. Restricting CORS to known origins and tightening bucket-metadata exposure would close both.

For calibration: the forged-JWT rejection is the kind of thing that is usually broken in a one-day-old project. It was not.

## The score

| Dimension | Score | Why |
|---|---|---|
| Core BaaS surface | 5/10 | Genuine breadth, shallow depth, unproven above hobby scale |
| Production readiness | 2/10 | One day old, one contributor, no backups, no PITR, no SLA |
| Security posture | 5/10 | Sound JWT and RLS, permissive CORS, bucket-metadata exposure |
| Client compatibility | 8/10 | Verified working with the real supabase-js client |
| Docs accuracy | 3/10 | Honest gaps section, undone by version drift and self-contradiction |
| Ownership value for its niche | 9/10 | Actually solves idle pausing and card-required friction |

The weighted verdict was 4 out of 10 against Supabase. The score is a readiness score, not a code-quality verdict. The implementation is considerably more substantial than a one-day-old repository with seven releases published in under two hours would lead you to expect.

## The six things between 4 and 10

This is the useful part, because the gap is specific and mostly mechanical rather than architectural.

1. **Done:** redeploy the demo from the tagged release and expose the running version in `/health`. Worth 1.5 points, because it converts every other claim from unverifiable to checkable.
2. **Done:** collapse conflicting documents into one truth, publish npm 1.6.0, and pin the installer to a tag instead of cloning `main`. Worth 1.0.
3. **Open:** ship a backup and point-in-time recovery story with a documented restore drill. Worth 1.5, and it is the single largest readiness gap.
4. **Open:** add a public test suite and a CI job that runs it on pull requests. Worth 1.0.
5. **Open:** close bucket-metadata enumeration and restrict CORS. Worth 0.5.
6. **Open:** add a second maintainer and public issue triage. Worth 0.5. A bus factor of one is a risk no feature compensates for.

That was 6.0 points on top of 4.0. The first two are now shipped; the score will not be revised until an independent retest verifies the result. Nothing on the remaining list requires rearchitecting. The current gap is a scheduling problem rather than a capability problem.

## Who should use it

Use FrancoBase if you are a solo developer or hobbyist who wants Supabase-shaped APIs without the idle pause or a credit card, if you self-host anyway and want vectors plus an MCP endpoint in one box, or if you want to read how a backend-as-a-service is actually built. The source is MIT and readable, and that has real value on its own.

Do not use it for anything with paying customers, compliance requirements, or a team depending on backups. If you want Supabase's shape with Supabase's reliability, use Supabase. FrancoBase's entire pitch is ownership, and that trade only pays off for people who can operate Postgres themselves.

A 4 out of 10 published by the people who built the thing is worth more than a 10 published by anyone else. We will re-test and republish when the number changes.

## Verify it yourself

- Live demo: https://francobase-render.onrender.com/dashboard
- Health and running version: https://francobase-render.onrender.com/health
- Landing page and semantic-search playground: https://wantprompt.com/francobase.html
- Source: https://github.com/jarrenmopar-star/francobase
- npm: https://www.npmjs.com/package/francobase
- Demo tools: https://wantprompt.com/francobase-tools.html

## Dated retest note — 2026-12-23 scale proof (score unchanged)

A local k6 scale-proof package now exists (`loadtest/` + `SCALE-PROOF.md`).
On the local v1.6.1 instance, REST table reads and storage bucket listing
completed 200-VU ramping runs with 0 HTTP errors (p95 195.50 ms and
181.31 ms respectively). Anonymous signup completed with 0 HTTP errors at
25.39 req/s before its synthetic-user safety cap stopped the run. The
health endpoint initially false-reported degraded under load because every
request TCP-probed every module; caching/coalescing probes for 2 seconds
raised health throughput from 413.06 to 766.11 req/s and cut p95 from
1,011.57 ms to 31.34 ms in a same-script rerun.

This is a dated measurement note, not a score revision. The original
4/10 verdict and dimension scores above are unchanged pending independent
retest. The tests were loopback-only, single-host, short-duration, and
narrow (empty RLS table read, bucket metadata only, anonymous signup only);
see `SCALE-PROOF.md` for methodology, raw summary files, cleanup, and
honest limits.

## Dated retest note — 2026-12-23 utility pack v1.7.0 (score unchanged)

Item 5 above (bucket-metadata enumeration + CORS) is now addressed in code:
private buckets are listed only for their owner or service_role, a private
bucket's metadata returns 404 to everyone else, and `FB_CORS_ORIGINS`
restricts CORS to an exact-origin allowlist (still permissive when unset, so
local development keeps working; `/admin/doctor` warns until it is set).
v1.7.0 also adds capabilities/OpenAPI discovery, doctor diagnostics, CSV
import/export, and bulk vector delete, and ships the health-probe cache from
the scale-proof note above to every copy. Score unchanged pending
independent retest; backups/PITR and a second maintainer remain open.

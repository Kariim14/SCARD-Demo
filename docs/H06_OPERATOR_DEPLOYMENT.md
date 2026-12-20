# H06 operator trace deployment

The Control Server serves one read-only C10 trace at
`/operator/trace?run_id=<run-id>&action_id=<action-id>`. Supply the two committed
identifiers in a bookmarkable management URL. The page shows the proposal,
state, C07 decision, execution grant, dispatch intent, C08 receipt, and
independent-verification status for that action.

## Enable the view

1. Install the project's existing pinned requirements and prepare the H02
   through H05 PostgreSQL schema. H06 adds no Python package, CDN, frontend
   build, or static asset server.
2. Apply `OperatorTrace(store).install_schema()` once with the schema setup
   role. The H06 migration adds the human account, run-role, and session records.
   Give the CS runtime the required read access to the trace and identity
   tables and permission to refresh the session's `last_seen`.
3. In the existing CS ASGI entry point use
   `create_app(store, c07=c07, enable_operator_trace=True)`. Keep the existing
   C07, C08, and database configuration. Use the lab's approved ASGI runner,
   management interface, and HTTPS. If TLS terminates at a proxy, configure
   the ASGI server to trust scheme forwarding only from that proxy. Hostnames,
   ports, DSNs, certificates, and the launch command belong to Mahmoud's
   deployment configuration.

## Session issuer

The view consumes the existing design's CS human session. The CS login or
trusted session issuer is a deployment dependency. H01–H06 do not yet ship
that login flow. Bind the issuer to the H06 session records or arrange the
approved CS authentication integration before exposing the operator URL.

- Provision a named enabled `scard_human_account` and an `operator` role in
  `scard_human_run_role` for each permitted run. The page looks up the current
  role and account on every request.
- After approved authentication, issue a cryptographically random opaque
  ASCII token in the `scard_session` cookie with Secure, HttpOnly, and
  SameSite=Strict. Store only its SHA-256 digest in `scard_human_session`,
  together with the authenticated user ID, context reference, creation time,
  last-seen time, and absolute expiry. Apply the 15-minute idle limit and
  eight-hour maximum lifetime. Revocation and disabling an account invalidate
  subsequent requests.
- Provisioning and role changes are restricted CS administration operations.
  The H06 page offers no approval, grant, or execution controls. The L1/L2
  consent path remains pending, so the page reports when human approval is
  required.

The page displays independent verification as unknown by default. When central
C09 intake is available, pass `operator_observation_lookup` to `create_app`.
This read-only callable receives the exact run, action, and attempt IDs for a
stored C08 applied receipt. Return `OperatorObservation` from
`scard_cs.operator_view` only for a previously authenticated and committed
C09 cycle. Return `None` when no such cycle is available. The view checks the
returned IDs and displays the cycle ID and observation time. A single observed
cycle does not report a sustained or final verification result.

## Local verification

Use the isolated PostgreSQL executable setting documented in `PROJECT_STATE.md`.
The targeted regression covers the HTML projection, secure session and run
scope checks, lifecycle and expiry display, and the existing C07/C08 dispatch
path. Its synthetic session fixtures are for F0 only.

```text
python -m unittest tests.test_h06_operator_trace tests.test_h05_dispatch -v
python -m pip check
```

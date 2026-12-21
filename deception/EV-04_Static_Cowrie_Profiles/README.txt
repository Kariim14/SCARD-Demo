GP-0067 | EV-04 - STATIC COWRIE LURE PROFILES (DESIGN BUNDLE)
Safety-Constrained Adaptive Cyber Response & Deception System
Owner: Ali (CY - C06 Decoy Validator & Controller / C13 Scenarios & Telemetry)
Target asset: DEC-01 (10.67.40.10), Cowrie SSH honeypot, medium interaction

STATUS: DESIGN ONLY.
Nothing here is built, deployed or executed. No Cowrie instance, no lab run, no D09
authorization and no D07/D12 pilot result is claimed. These are the three immutable
static profile overlays that the A1_activate_decoy action would switch between, in the
shape the SDD fixes, plus the digests that let VER-01 prove which one is live.

WHAT IS IN THIS BUNDLE
  bundle_manifest.json                  machine-readable manifest: per-profile file list,
                                        per-file SHA-256, marker digests, design bundle digest,
                                        invariants, traceability, open items
  EV-04_static_cowrie_profile_bundle_spec.md
                                        the written spec: scope, invariants, structure,
                                        marker truth table, build and verification procedure
  profiles/cowrie-prof-base-v1/         empty baseline (no /opt/staging payload)
  profiles/cowrie-prof-med-v1/          low-key routine: /opt/staging/README.txt only
  profiles/cowrie-prof-high-v1/         high lure: /opt/staging with README, backups/manifest.txt,
                                        backups/README.txt, ops/restore.md, configs/staging.env.example
  shared/userdb_ops_probe.txt           non-secret synthetic Cowrie userdb entry used by VER-01
  tools/verify_bundle.sh                read-only checker: recomputes every digest, checks the
                                        marker presence/absence rules, checks the fixed invariants

WHAT IS FIXED BY THE SDD (do not change without the team)
  three profiles only: base / med / high; variants_supported = false; select_profile only
  hostname order-staging-01; new sessions only; existing sessions untouched
  DEC-01 egress to MON-01 10.67.50.20 TCP/1514,1515 only
  zero real lab IPs and zero real credentials anywhere in the lure content
  markers: /opt/staging presence + pinned SHA-256, observed only over VER-01 -> GW-01 -> DEC-01:22

WHAT IS STILL OPEN (see the spec, section 8)
  the exact DEC-01 sshd -V banner (the value here is the design placeholder used across the pack)
  the deployed bundle digest after the Cowrie build
  live marker observability and zero-restart switching (D07/D12, after D09)

Verify at any time with:  bash tools/verify_bundle.sh

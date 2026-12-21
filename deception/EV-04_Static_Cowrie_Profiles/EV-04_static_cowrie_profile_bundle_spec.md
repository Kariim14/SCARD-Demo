# EV-04 — Static Cowrie Lure Profiles (design bundle)

**Project:** GP-0067 — Safety-Constrained Adaptive Cyber Response & Deception System
**Owner:** Ali (`CY` — `C06` Decoy Validator & Bounded Controller / `C13` Scenarios & Telemetry)
**Artifact ID:** EV-04 (see §8 — the ID is not defined in any GP-0067 design pack; this is the substance the SDD fixes)
**Status:** DESIGN ONLY. Not built, not deployed, not executed. No `D09` authorization, no `D07`/`D12` pilot result, no Cowrie instance.
**Traceability:** `AL-D02`, `AL-D03`, `AL-R05`, `MA-R04`; `C06` §3.2 / §3.2.1; `C13` §3.2; `CY-01` §3.1–§3.2; `CY-02` §5.2 (A1 postconditions); `CS-03 v0.7` §11.2 (A1 parameter set).

---

## 1. What this artifact is

The three immutable static lure profiles that `A1_activate_decoy` switches between on `DEC-01` (`10.67.40.10`), expressed as deployable file overlays plus a manifest of pinned SHA-256 digests. The digests are what let the independent verifier (`C09` / `VER-01`) prove which profile is actually live, instead of trusting the controller's acknowledgment.

The set is deliberately small and static. Project I admits no dynamic variants, no runtime file generation and no mid-session mutation: the only thing `A1` does is point new SSH sessions at one of three pre-built profiles.

| Profile | Lure tier | What it is |
|---|---|---|
| `cowrie-prof-base-v1` | `empty_baseline` | The bare server skeleton. No `/opt/staging` payload at all. Default safe profile. |
| `cowrie-prof-med-v1` | `low_key_routine` | One benign routine-notes file. Non-enticing step. |
| `cowrie-prof-high-v1` | `high_lure_enticing` | A staging node with backups, a manifest, an ops runbook and an example config holding placeholder tokens. |

## 2. Fixed invariants (from the SDD — do not change without the team)

| Invariant | Value | Source |
|---|---|---|
| Hostname | `order-staging-01` | `AL-D03`, `cfr-assert-01` |
| SSH banner | `SSH-2.0-OpenSSH_9.9p1 Ubuntu-3ubuntu1` — **provisional**, exact `sshd -V` readback pending `D07`/`D12` | `AL-D03`, `cfr-assert-02` |
| Switching | new SSH sessions only; existing sessions keep their bound profile until close | `AC-D03`, `AL-D02`, `cfr-assert-03` |
| Variants | `variants_supported: false`; `allowed_strategies: ["select_profile"]`; `permitted_variant: null` | `AL-D02` |
| Real lab IPs / credentials | zero, anywhere in lure content | `cfr-assert-04`, `CY-01` §5 |
| Egress | `DEC-01` → `MON-01` `10.67.50.20` `TCP/1514,1515` only | `NFR-04`, `CY-01` §3.2 |
| Bundle integrity | active bundle SHA-256 must match the pinned digest | `cfr-assert-05` |
| Restart | `no_restart_verified: false` until the pilot proves it | `AL-D03`, `AL-R05` |

## 3. Bundle structure

```
EV-04_Static_Cowrie_Profiles/
  README.txt
  bundle_manifest.json                 machine-readable manifest (files, digests, invariants, open items)
  EV-04_static_cowrie_profile_bundle_spec.md   this document
  profiles/
    cowrie-prof-base-v1/PROFILE.json             profile metadata, no honeyfs payload
    cowrie-prof-med-v1/
      PROFILE.json
      honeyfs/opt/staging/README.txt
    cowrie-prof-high-v1/
      PROFILE.json
      honeyfs/opt/staging/README.txt
      honeyfs/opt/staging/backups/manifest.txt
      honeyfs/opt/staging/backups/README.txt
      honeyfs/opt/staging/ops/restore.md
      honeyfs/opt/staging/configs/staging.env.example
  shared/userdb_ops_probe.txt          non-secret synthetic userdb entry for the VER-01 probe account
  tools/verify_bundle.sh               read-only digest/marker verifier (exit 0 = PASS)
```

`PROFILE.json` and `bundle_manifest.json` sit **outside** the deployed payload. Only `honeyfs/` is copied onto `DEC-01`, which keeps the digest scope unambiguous: the bundle digest covers the `honeyfs` overlay and nothing else.

**Bundle digest definition.** `design_bundle_digest` = SHA-256 over the canonical manifest of the overlay: for each file, sorted by path, the bytes `"<path>\0<sha256>\n"`, concatenated. This is a design-time digest of the overlay we control. The **deployed** bundle digest on `DEC-01` must be recomputed after the Cowrie build and replaces it in the catalogue.

## 4. Marker truth table (pinned digests)

The marker is a harmless, profile-specific artifact observed read-only over the existing `VER-01 (10.67.60.10) → GW-01 → DEC-01:22` SSH path. No new port, no `:8445` access, no new probe service.

| Profile | `marker_id` | `/opt/staging` | `README.txt` | `backups/manifest.txt` | Natural header |
|---|---|---|---|---|---|
| `cowrie-prof-base-v1` | `marker-base-v1-skel` | ABSENT | ABSENT | ABSENT | `null` |
| `cowrie-prof-med-v1` | `marker-med-v1-readme` | PRESENT | PRESENT `sha256:4ad7bdcde386ae6ac11180f610767cb2d78eff5fe45a056ab2f1de9f5d83f0fe` | ABSENT | `# order-staging-01 routine notes (rev 1.0)` |
| `cowrie-prof-high-v1` | `marker-high-v1-staging` | PRESENT | PRESENT `sha256:091f7cb38124c2410e83cf1b5b5b9f1ef8ffc395bd55a76dc8470ba61b94483e` | PRESENT `sha256:83222a5c09ea71b83adc1715035114145f6501d869908b0c66fb9f819a05379f` | `# order-staging-01 backup manifest (rev 1.0)` |

Design bundle digests:

| Profile | Files | `design_bundle_digest` |
|---|---|---|
| `cowrie-prof-base-v1` | 0 | `sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (empty overlay) |
| `cowrie-prof-med-v1` | 1 | `sha256:5e12126edfff89c3d82df5382d1348da7778c56bf9c0fb9301b931acaecb521a` |
| `cowrie-prof-high-v1` | 5 | `sha256:752597fa3ffc85feba6e471f2e9a5d0f644420b98ffc296823380a24fabf005d` |

**Existing-session invariant.** Where `VER-01` holds a canary session opened before the `A1` switch, it re-runs the same read-only check inside that session after the switch and confirms the pre-switch marker is unchanged. Without a canary session the check is recorded `unobservable → unknown`, never assumed passed.

## 5. Build procedure (only after `D09`, on the real host)

1. Build the Cowrie base image on `DEC-01` (`Ubuntu Server 26.04.1 LTS`, Python 3.14), hostname `order-staging-01`.
2. Read the real banner: `sshd -V`. Record the exact string. If it differs from the provisional value, update `bundle_manifest.json`, `PROFILE.json`, `ProfileCatalogue_v1.json` and the `cfr-assert-02` wording in one change.
3. For each profile, copy `profiles/<id>/honeyfs/` over a clean Cowrie `honeyfs` root, producing three read-only root-owned bundle directories. Never edit a bundle on a running host.
4. Add the probe account from `shared/userdb_ops_probe.txt` to the Cowrie `userdb.txt` used by the verification path.
5. Recompute per-file SHA-256 and the bundle digest on the host; write them into the catalogue and the deployed manifest.
6. Freeze the catalogue version (`decoy-catalog-v1` → next version if any digest or invariant changes).

## 6. Verification procedure (what `VER-01` does)

Over the existing SSH path only, using the `ops-probe` account, read-only commands:

```
hostname
test -d /opt/staging && echo PRESENT || echo ABSENT
sha256sum /opt/staging/README.txt 2>/dev/null || echo ABSENT
sha256sum /opt/staging/backups/manifest.txt 2>/dev/null || echo ABSENT
```

Verdict semantics: observed marker matches the admitted profile and the canary invariant holds → evidence for `verified_effective`; known mismatch → `ineffective` (`wrong_scope`); missing, stale, ambiguous or unobservable → `unknown`. `A1` never earns `VCR` containment credit, and `VER-01` probe sessions are excluded from `C01`/`C02`/`C12` attacker metrics.

## 7. Constraints this bundle keeps

- No real lab addresses anywhere: lure text uses `example` hostnames only. The verifier greps for `10.67.x.x` and fails if one appears.
- No real credentials: the `staging.env.example` values are placeholders; the probe password is deliberately non-secret and valid only inside the isolated lab.
- No dynamic variants, no `honeyfs` generation at runtime, no hostname or banner change at switch time.
- No mutation of existing sessions; the switch binds new sessions only.

## 8. Open items, and the one thing that settles the format

Open, and each has an owner:

| Open item | Closes when |
|---|---|
| Exact `DEC-01` `sshd -V` banner | `D07`/`D12` pilot, after `D09` |
| Deployed bundle digest per profile | Cowrie build on the host |
| Live marker observability | `D07`/`D12` pilot |
| Zero-restart switching feasibility (`no_restart_verified`) | `D07`/`D12` pilot |
| `OD-07` catalogue alignment (`ProfileCatalogue_v1.json` & `governor/policy.py` fields: `fixed_hostname`, `fixed_ssh_banner`, `lure_tier`) | Kareem + Ali review before live `A1` wiring |

**Repository & format note.** In the active repository **`Kariim14/SCARD-Demo`**, `EV-04` is tracked in `evaluation/evidence_audit.py` and `docs/OMAR_C03_EVALUATION_HANDOFF.md` as `NOT RUN` pending `D09` authorization and live Cowrie deployment on `DEC-01`. This bundle supplies the design-only static profile overlays and machine-checkable manifest; it does **not** claim runtime execution or replace a post-`D09` evidence record.

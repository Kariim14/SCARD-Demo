# M06 — Offline VM Deployment & `EV-01.2` Preflight Runbook (`MAHMOUDAHMED`)

**Date:** 2026-12-20
**Owner:** Mahmoud Ahmed Ibrahim Ahmed Abdelmageed (`CY Lead`)
**Status:** `HOST-READY / IN-VM PREFLIGHT PENDING` — Host capacity check, `NFR-01` NIC audit, prototype ISO build, and ISO attachment on powered-off `GW-01` and `VER-01` are **DONE**. In-VM installation and `EV-01.2` console checks below have **NOT** been executed yet and must be run inside each VM console before `M07`.

> **Stage Honesty:** Local laptop VM runs are **prototype runs**, never formal university `D09` experiments.

## 1. Verified Host Audit (`D:\GP0067_Lab\Reports\M06_host_capacity_report.txt`)

- **Host:** `MAHMOUDAHMED` — Intel Core i7-12700H (`14` cores / `20` threads)
- **Host RAM:** `15.69 GB` total | `6.04 GB` free at audit time *(close heavy apps before booting the `GW-01 + VER-01` = `2 GB` or `GW-01 + VER-01 + WS-01 + CTRL-01` = `5 GB` slice)*
- **Disk `D:\`:** `11.09 GB` free | `100.71 GB` used
- **Running VMs:** `(none)`
- **GP-0067 `NFR-01` NIC Audit:** **0 violations** across all 9 GP-0067 VMs (`GP0067-BASE` = `none`; `GW-01` = `nic1..nic7=intnet`; `WS-01`, `VER-01`, `BENIGN-01`, `APP-01`, `DB-01`, `DEC-01`, `CTRL-01` = `nic1=intnet`).

## 2. Built Read-Only Prototype ISO (Attached to Powered-Off `GW-01` & `VER-01`)

- **ISO Path:** `D:\GP0067_Lab\ISOs\gp0067_prototype.iso`
- **Size:** `360,448` bytes (`ISO9660 + Joliet`, VolumeName `GP0067_PROTO`, LF endings normalized on `.sh` files, zero `.pem`/`.db`/`__pycache__`)
- **SHA-256:** `25a6ccbfa1d7f6d9970f1ac2355fc92a6664b6352226eea844e00dbdb3332c1d`
- **Verified Attachments:**
  - `GW-01`: `SATA-1-0="D:\GP0067_Lab\ISOs\gp0067_prototype.iso"` (`nic1..nic7=intnet`, `nic8=none`)
  - `VER-01`: `SATA-1-0="D:\GP0067_Lab\ISOs\gp0067_prototype.iso"` (`nic1=intnet`, `nic2..nic8=none`)

## 3. Exact In-VM Console Commands (`PENDING IN-VM EXECUTION`)

Log in as user `gp0067` inside each VM console (boot only `GW-01` + `VER-01` = `2 GB` RAM first, or add `WS-01` = `3 GB` RAM for the `ws01` boundary check).

### Step A — Inside `GW-01` (`1024 MB`)
```bash
sudo mkdir -p /mnt/gp0067_proto && sudo mount -o ro /dev/sr0 /mnt/gp0067_proto
sudo bash /mnt/gp0067_proto/deploy/install_on_gw01.sh
sudo bash /opt/gp0067/app/deploy/preflight_ev01_2.sh --role gw01
```
*(Expected: `gp0067-gw.service` active on `:8443`, `EV-01.2 PREFLIGHT PASSED (role=gw01)`.)*

### Step B — Inside `VER-01` (`1024 MB`, while `GW-01` is running)
```bash
sudo mkdir -p /mnt/gp0067_proto && sudo mount -o ro /dev/sr0 /mnt/gp0067_proto
sudo bash /mnt/gp0067_proto/deploy/install_on_ver01.sh
sudo bash /opt/gp0067/app/deploy/preflight_ev01_2.sh --role ver01
```
*(Expected: `GET /api/v1/gateway/ruleset/readback` -> `200`, `POST /api/v1/gateway/actions/execute` -> `403`, `EV-01.2 PREFLIGHT PASSED (role=ver01)`.)*

### Step C — Optional `WS-01` Isolation Check (`+1024 MB` = `3 GB` slice)
Copy or run `preflight_ev01_2.sh --role ws01` (or attach ISO temporarily to powered-off `WS-01` with `deploy\attach_prototype_iso.ps1 -VmName WS-01`):
```bash
sudo mkdir -p /mnt/gp0067_proto && sudo mount -o ro /dev/sr0 /mnt/gp0067_proto
sudo bash /mnt/gp0067_proto/deploy/preflight_ev01_2.sh --role ws01
sudo umount /mnt/gp0067_proto
```
*(Expected: `WS-01` blocked from `10.67.20.1:8443` and `10.67.60.10:8444`.)*

### Step D — Detach ISO After Install (Power Off VMs First)
```powershell
powershell -ExecutionPolicy Bypass -File "D:\college\7th Term\Project I\gp0067_prototype\deploy\attach_prototype_iso.ps1" -VmName GW-01 -Detach
powershell -ExecutionPolicy Bypass -File "D:\college\7th Term\Project I\gp0067_prototype\deploy\attach_prototype_iso.ps1" -VmName VER-01 -Detach
```
*(Then take clean VirtualBox snapshots `gw01-c08-ready` and `ver01-c09-ready` before starting `M07`.)*

# M00 — Local Lab & Prototype Plan (`MAHMOUDAHMED`, GP-0067 Project I)

**Date:** 2026-12-20
**Owner:** Mahmoud Ahmed Ibrahim Ahmed Abdelmageed (`CY Lead` — Mini Lab, `C08` Gateway Adapter, `C09` Independent Verifier)
**Status:** `LOCAL LAB SNAPSHOTTED / F0 PROTOTYPE IN PROGRESS` — Formal `D09` university evaluation baseline (`64 GB` host, `9 VMs`, `38 GB` RAM in `CY-01`) remains unchanged as the SDD baseline; local prototype runs on `MAHMOUDAHMED` are **never** confused with formal university `D09` experiments.

## 1. Host Specs & Constraints (`MAHMOUDAHMED`, Verified)

| Resource | Measured Value | Operational Rule |
|---|---|---|
| OS / Shell | Windows 11 Pro (Build 22631), PowerShell 5.1 | Report source: `D:\GP0067_Lab\Reports\host_recon_report.txt` |
| CPU | Intel Core i7-12700H (`14` cores / `20` threads) | Sufficient for active test slice |
| Host RAM | `15.69 GB` total | **Do NOT** apply the `38 GB` university RAM table. Local profile is `8.75 GB` across all 8 VMs; boot only the active slice (e.g., `GW-01 + WS-01 + VER-01 + CTRL-01` = `5 GB`). |
| Disk (`D:\`) | `~11.1 GB` free (post-snapshots) | **Never** use `-FullClone` and **never** copy large ISOs. |
| Virtualization | VirtualBox `7.2.6r172322` (`D:\GP0067_Lab\VMs`) | `VBS=2 / HVCI=True / HypervisorPlatform=1 / VirtualMachinePlatform=1` (NEM fallback active) |
| Host Python / Git | Python `3.13.2` (`.venv` at `gp0067_prototype\.venv`), Git `2.45.1.windows.1` | Pinned versions match offline wheelhouse 1:1 |
| Ubuntu ISO (in place) | `D:\Setups and Installers\ubuntu-26.04.1-live-server-amd64.iso` | Referenced in place; not copied |
| Kali ISO (pending `ATT-01`) | `D:\Setups and Installers\kali-linux-2025.3-installer-amd64.iso` | Not cloned yet |

## 2. Pre-Baked Base Image & Offline Tooling (Inside ALL 8 VMs)

- **Guest OS:** Ubuntu Server `26.04.1 LTS` (Minimal, `Python 3.14`)
- **Linux User:** `gp0067` (with `sudo` and `openssh-server`, `PasswordAuthentication yes`) — **NOT** `gpadmin`.
- **Pre-installed System Packages:** `nftables`, `python3`, `python3-venv`, `python3-pip`, `chrony`, `curl`, `iproute2`, `iputils-ping`, `netcat-openbsd`, `tcpdump`, `sqlite3`, `jq`, `openssh-server`. Cloud-init network config disabled; `/etc/machine-id` reset before cloning.
- **Pre-baked `/opt/gp0067_prep/` inside every VM:**
  - `02_base_vm_linux_prep.sh`
  - `04_gw01_configure_network_and_nft.sh`
  - `05_guest_set_static_ip.sh`
  - `wheelhouse/` — unpacked `wheelhouse.tar.gz` (all 31 offline Linux `x86_64` Python `3.14` wheels). Create venvs **100% offline** via `pip install --no-index --find-links=/opt/gp0067_prep/wheelhouse ...`.

## 3. Ready Linked-Clone VMs, Snapshots & `NFR-01` Isolated Topology

All 8 cloned VMs use **VirtualBox `intnet` switches ONLY** (zero NAT/Bridged adapters, zero default route, IPv6 disabled).

| VM | RAM | vCPU | Network / Interface | Static IP / Gateway | Clean Baseline Snapshot | UUID |
|---|---|---|---|---|---|---|
| `GP0067-BASE` | Base | Base | `nic1=none`, ISO ejected | N/A | `clean-base-no-nat` | `f2878b63-07b8-4c23-88db-9b39680d6989` |
| `GW-01` | `1024 MB` | `2` | 7 `intnet` NICs (`if-attack`..`if-verification`, MACs `02:67:00:00:01:01..07`) | `10.67.10.1`..`10.67.60.1` | `gw01-base-drop` | `f4b26bae-9bdd-4b87-83b0-811ae7df21f1` |
| `WS-01` | `1024 MB` | — | `gp0067-client` | `10.67.20.20/24` via `10.67.20.1` | `ws01-ip-ready` | `eb64cf6c-df35-43b4-ab5f-77b618d74038` |
| `VER-01` | `1024 MB` | — | `gp0067-verif` | `10.67.60.10/24` via `10.67.60.1` | `ver01-ip-ready` | `a49defb5-4241-40d7-88b5-b34c4aec795f` |
| `CTRL-01` | `2048 MB` | — | `gp0067-mgmt` | `10.67.50.10/24` + secondary `10.67.50.20/24` (`MON-01`) via `10.67.50.1` | `ctrl01-ip-ready` | `e11aba55-8824-464e-8394-0d3ab9fc2fad` |
| `BENIGN-01` | `768 MB` | — | `gp0067-client` | `10.67.20.10/24` via `10.67.20.1` | `benign01-ip-ready` | `74e16514-a26d-4b58-9d6e-e182bae2e4e1` |
| `APP-01` | `1024 MB` | — | `gp0067-business` | `10.67.30.10/24` via `10.67.30.1` | `app01-ip-ready` | `c735eaff-9628-4828-bb72-bf07ecd2101f` |
| `DB-01` | `1024 MB` | — | `gp0067-database` | `10.67.31.20/24` via `10.67.31.1` | `db01-ip-ready` | `16b16e2e-5db7-456b-8e2d-a4924ae0e4af` |
| `DEC-01` | `1024 MB` | — | `gp0067-decoy` | `10.67.40.10/24` via `10.67.40.1` | `dec01-ip-ready` | `162e2966-384c-4050-8ab4-a6d12cc218b9` |

- `GW-01` currently sits on the 7-NIC single `if-client` baseline with IPv4 forwarding ON, IPv6 OFF, and default-DROP `/etc/nftables.conf` (`gp0067_containment` before `ct state established,related accept`). Upgrade to the `br-client` 8-NIC L2 split when implementing `A3`/`A7` L2 isolation.
- `APP-02` is deferred to Project II. `ATT-01` (Kali) is not cloned yet.

## 4. Operational & Sync Rules

1. **Moving code into isolated VMs (`NFR-01`):** Never re-attach NAT/Bridged adapters to isolated VMs. Package source code into a small read-only `.iso` mounted on the VM's SATA DVD drive, or deploy from `CTRL-01` over `gp0067-mgmt` once staged.
2. **Active slice RAM rule:** Boot only the VMs needed for the active slice (e.g., `GW-01 + WS-01 + VER-01 + CTRL-01` = `5 GB`).
3. **Google Drive sync:** Use `python "D:\college\7th Term\Project I\Drive_sync.py" pull|push` in a single command.
4. **Evidence honesty:** Clearly tag `F0` (host unit/contract), `F1` (3-owner software rehearsal), and `F2` (isolated local VM runs). Never present simulated results or local prototype runs as formal university `D09` evidence.

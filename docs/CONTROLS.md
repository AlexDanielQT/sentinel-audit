# Sentinel Audit control catalog

## Local controls

The expected conditions below define the baseline policy. `FAIL` means that valid evidence contradicts the condition. For every row, denied, missing, malformed, or incomplete evidence needed for a decision yields `UNAVAILABLE`. Use `NOT_APPLICABLE` only when positive evidence establishes that the required subsystem or feature is outside the control's scope. Severity describes a confirmed failure's baseline impact.

| ID | Control | Evidence and expected condition | Failure severity |
| --- | --- | --- | --- |
| `FS-001` | Root ownership of account metadata | `lstat` on `/etc/passwd` and `/etc/group`. Both paths must be regular files owned by UID 0. A symlink is a known policy failure. | High |
| `FS-002` | Write permissions on account metadata | Mode bits from `lstat` on regular `/etc/passwd` and `/etc/group` files. Both must disallow group and other writes. A non-regular path leaves this mode check unavailable and is evaluated by `FS-001`. | High |
| `FS-003` | Sticky bit on a shared temporary directory | Metadata for `/tmp`. If it is a directory writable by others, the sticky bit must be set. A directory without other-write permission meets the policy. Evidence that the path resolves to something other than a directory leaves this check unavailable. | Medium |
| `KR-001` | Address-space layout randomization | `/proc/sys/kernel/randomize_va_space` must report `2` (full randomization). | Medium |
| `KR-002` | Kernel address visibility | `/proc/sys/kernel/kptr_restrict` must report `1` or `2`. | Medium |
| `KR-003` | Kernel log access | `/proc/sys/kernel/dmesg_restrict` must report `1`. | Medium |
| `KR-004` | Protected hard links | `/proc/sys/fs/protected_hardlinks` must report `1`. | Medium |
| `KR-005` | Protected symbolic links | `/proc/sys/fs/protected_symlinks` must report `1`. | Medium |
| `KR-006` | Core dumps from privileged processes | `/proc/sys/fs/suid_dumpable` must report `0`. | High |
| `NW-001` | IPv4 forwarding on a non-router | `/proc/sys/net/ipv4/ip_forward` must report `0` under the operator-selected non-router policy. Without a selected role, return `UNAVAILABLE`. A declared router is `NOT_APPLICABLE`. | Medium |
| `NW-002` | IPv4 ICMP redirects on a non-router | Current `accept_redirects` flags under `/proc/sys/net/ipv4/conf/` must be `0` for `all` and every interface, including loopback. Apply the same role rules as `NW-001`. An unstable interface inventory leaves the result unavailable unless a valid enabled flag already confirms failure. | Medium |
| `NW-003` | IPv4 source-routed packets | Current `accept_source_route` flags under `/proc/sys/net/ipv4/conf/` must be `0` for `all` and every interface, including loopback. An unstable interface inventory leaves the result unavailable unless a valid enabled flag already confirms failure. | Medium |

For aggregate conditions, complete evidence is required for `PASS`. One verified violating operand is sufficient for `FAIL`. A result should retain only policy-relevant facts such as a mode classification or counts, with no interface names or account file contents.

## Scope and limitations

- The first release covers the visible local Linux environment and its current namespaces. Container evidence describes the container's view. The tool performs no network scanning, remote collection, credential inspection, or automatic remediation.
- The baseline does not cover IPv6 forwarding, package vulnerabilities, firewall policy, ACLs, kernel build settings, or persistence of current sysctl values after restart. Missing procfs values are evidence gaps unless feature absence is established independently.
- Findings describe the evaluated controls and their observation window. Reports make no claim of formal compliance, certification, or comprehensive system security.

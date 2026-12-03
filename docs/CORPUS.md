# Corpus — F0

Ground truth for F1 (scale), F3 (correlation) and F4 (rule recall/precision).
Files live outside the repo in `.corpus/` (git-ignored) and are referenced by
path; nothing here is copied into a case or a commit.

## Sources, licence, attribution

| Set | Source | Licence | Notes |
|---|---|---|---|
| `samples/` | [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) by Samir Bousseaden, commit `4ceed2f4706daf601c212a8f91c113dd85349a2c` | GPL-3.0 | 16 of 278 files, selected for rule coverage; original filenames are preserved (the `__` is the flattened path) |
| `multihost/` | generated from `samples/Command and Control__DE_RDP_Tunnel_5156.evtx` | derived from the above | synthetic, not evidence |
| `negative/` | generated from a bundled test fixture and the sample above | synthetic | synthetic, not evidence |
| `fixtures/` | generated from the sample above and `security_4624_4673_token_manip.evtx` | synthetic | scale fixtures for `docs/BENCHMARKS.md` |

GPL-3.0 is why the samples are **not** committed: keeping them in `.corpus/`
avoids relicensing the repository. Attribution is this section; each original
file keeps its path in its name.

## Samples (16 files, labels measured 2026-12-03)

Labels are the rules that actually fired, from the same evaluator the UI and
MCP use (`bench --findings`). `—` means no rule fired. Re-run the command to
reproduce.

| File | Events | Event ids present | Findings fired |
|---|---:|---|---|
| `Command and Control__DE_RDP_Tunnel_5156.evtx` | 101 | 5156, 4688, 5158, 4624, 4648, 4672, 1102 | audit_log_cleared, explicit_credentials |
| `Command and Control__DE_RDP_Tunneling_4624.evtx` | 18 | 4624 | — |
| `Command and Control__DE_RDP_Tunneling_TerminalServices-RemoteConnectionManagerOperational_1149.evtx` | 228 | 1155, 258, 1136, 261, 1149 | — |
| `Credential Access__ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx` | 55 | 5136, 4662, 4719, 4738, 4702, 1102, 4742 | audit_log_cleared, audit_policy_changed, scheduled_task_changed |
| `Credential Access__CA_4624_4625_LogonType2_LogonProc_chrome.evtx` | 4 | 4624, 4625 | — |
| `Credential Access__CA_Mimikatz_Memssp_Default_Logs_Sysmon_11.evtx` | 1 | 11 | — |
| `Credential Access__CA_teamviewer-dumper_sysmon_10.evtx` | 1 | 10 | — |
| `Credential Access__discovery_sysmon_1_iis_pwd_and_config_discovery_appcmd.evtx` | 40 | 1 | — |
| `Credential Access__kerberos_pwd_spray_4771.evtx` | 12 | 4768, 4771, 1102 | audit_log_cleared |
| `Credential Access__remote_pwd_reset_rpc_mimikatz_postzerologon_target_DC.evtx` | 7 | 4624, 5145, 1102, 4776, 4724 | audit_log_cleared, password_reset |
| `Defense Evasion__DE_104_system_log_cleared.evtx` | 1 | 104 | audit_log_cleared |
| `Defense Evasion__DE_Fake_ComputerAccount_4720.evtx` | 2 | 4720 | account_created |
| `Lateral Movement__LM_ScheduledTask_ATSVC_target_host.evtx` | 34 | 4624, 4672, 5145, 4776, 5140, 4688, 4661, 1102, 4698, 4699 | audit_log_cleared, scheduled_task_changed |
| `Persistence__Network_Service_Guest_added_to_admins_4732.evtx` | 2 | 4732 | privileged_group_change |
| `Privilege Escalation__Runas_4624_4648_Webshell_CreateProcessAsUserA.evtx` | 3 | 1102, 4648, 4624 | audit_log_cleared, explicit_credentials |
| `Privilege Escalation__System_7045_namedpipe_privesc.evtx` | 1 | 7045 | service_installed |

Coverage: 14 of the 16 bundled rules have a positive sample. **Not measured**
(no sample in this selection, F4 must report them as such): `account_lockout`
(4740), `system_time_changed` (4616), `audit_tamper` (1100), `rdp_logon_from_public_ip`
and `rdp_failure_from_public_ip` (4624/4625 with a public `IpAddress`; the sample
IPs are private), `encoded_command` (4688 with an encoded command line), and
`privileged_group_change` for 4728/4756/4729/4733 (only 4732 is covered).
`service_installed` also accepts 4697; only 7045 is covered.

## Multi-host set (positive set for F3 chains)

Three 100 MB files (`PC01.evtx`, `PC02.evtx`, `PC03.evtx`), each 161 499
events and 0 parse errors. They are the **same** events with:

- `Computer` patched in place (`PC01.example.corp` → `PC02…`/`PC03…`), same
  UTF-16 length so every BinXML length stays valid;
- every rendered `TimeCreated` shifted: PC02 +60 s, PC03 +120 s relative to
  PC01;
- record ids rewritten per file, so no record id collides across evidence.

Expected chains (F3 gate): for each shared `user`, `ip`, `logon_id` or
`process` value, a cross-host edge exists between PC01 and PC02 with Δt=60 s and
between PC01 and PC03 with Δt=120 s; same-evidence pairs are never linked; every
edge carries both `record_id`s, the shared value and `hypothesis: true`. The set
is synthetic, so it proves the join works, not that these hosts existed.

`negative/PC04_skew_24h.evtx` is the clock-skew negative: the same 5 742 logon
records, 24 hours ahead of PC01. With a 300 s window it must produce **no**
cross-host edges against PC01–PC03 until a manual session offset is applied
(F3 `timeline_adjustments`). Raw timestamps stay untouched.

## Negative set (must not fire / must not link)

| File | Contents | Expected |
|---|---|---|
| `negative/busy_logons_20mb.evtx` | 5 742 × 4624, no 4625 | `failed_logon_burst` must not fire; 0 findings in total |
| `negative/svchost_mass_20mb.evtx` | 32 219 events from the RDP-tunnel chunk (many svchost paths, 1102 per chunk) | `encoded_command` and `failed_logon_burst` must not fire; `audit_log_cleared` fires 319 times and that is correct, not a false positive |
| `negative/PC04_skew_24h.evtx` | 5 742 × 4624, +24 h | 0 findings; no cross-host link inside a 300 s window |
| `samples/Credential Access__CA_4624_4625_LogonType2_LogonProc_chrome.evtx` | 3 × 4624, 1 × 4625 | `failed_logon_burst` must not fire (min_count is 5) |
| PID reuse | `native/src/proctree.rs` unit tests (`a_reused_pid_does_not_become_the_parent`) | a reused PID must not become a parent |

`busy_logons_20mb.evtx` is the "busy account" negative; `svchost_mass` is the
"mass process" negative. PID reuse is asserted in code rather than a file
because the proctree tests build exact event sequences; F3 adds the same shape
to the correlation index test.

## Regeneration

```bash
# 1. samples (once, needs network)
mkdir -p .corpus/samples
curl -L https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/archive/4ceed2f4706daf601c212a8f91c113dd85349a2c.tar.gz \
  | tar -xz -C /tmp
# copy the 16 files listed above from /tmp/EVTX-ATTACK-SAMPLES-*/ to .corpus/samples/,
# replacing "/" in the original path with "__".

# 2. generated sets (local, deterministic)
scripts/corpus.sh
```

`scripts/corpus.sh` builds the scale fixtures, the three hosts and the negative
files, and verifies each with the parser. It fails if a file has parse errors.

## Loading check

```bash
native/target/release/bench .corpus/samples/*.evtx --inspect
```

2026-12-03: all 278 upstream files and all 22 local corpus files parse with
0 errors (the 16 samples, 3 hosts, 3 negatives).

# Changelog

All notable changes to redStackPRO are recorded here. The project uses semantic
versioning, and dates are UTC.

## [0.11.1] (2026-12-02)

### Fixed

- A reboot now actually retries a failed operator kit. The desktop marker told
  the operator that rebooting would redo a package that did not install, and on
  a live AWS range it did not, because the retry depended on the cloud re-running
  user data and EC2Launch does not. The script now registers its own scheduled
  task, which runs at startup as SYSTEM, re-runs the kit, and unregisters itself
  once every package is installed. That is ours rather than the provider's, so it
  behaves the same on all three clouds, and it is the same approach the GCP domain
  controller promotion already uses. The retry deliberately does not redo the
  hosts file or the SSH key: the hosts step appends, so repeating it would stack a
  duplicate block on every boot, and the key is already on disk from the first
  run. If the task cannot be registered, the marker says so instead of promising
  a retry that will not happen.

- `deploy.ps1` works from a path containing an apostrophe or a space. It builds a
  bash command line from the directory it sits in, and both characters broke the
  quoting, so an export unzipped under a folder like `C:\Users\O'Brien\ranges`
  failed at the first command with a shell error that said nothing about the path.

- `python -m redstackpro` runs the CLI. It answered "cannot be directly executed",
  which reads like a broken install rather than a missing entry point. The console
  script is still the documented way in, but `python -m` is what you reach for when
  the scripts directory is not on PATH, which is the normal state of a fresh
  virtualenv on Windows and of a `pip install --user`.

- The offense briefing no longer describes a redirector the stack does not have.
  The intro already checked whether one existed, but the bullets below it did not,
  so a stack built without a redirector told its operator that a beacon calls a
  front door that was never deployed. It now says that a beacon calls the
  teamserver's own address and nothing stands in front of it.

## [0.11.0] (2026-12-01)

### Added

- The Windows operator box records the version of every tool it installed, in the
  setup transcript and on the desktop marker, so a problem that appears after a
  tool ships a new release can be tied to a version instead of guessed at. The
  kit is deliberately not pinned: the MobaXterm package fetches its installer
  from the vendor's own site and old release URLs are retired, so a pin makes
  permanent exactly the failure a floating version recovers from, and the other
  four tools are installed and left alone. MobaXterm is the one tool redStackPRO
  holds a configuration contract with, since its saved sessions are written by
  hand into `MobaXterm.ini` in a positional format, so the box compares the
  installed major against the one that format was verified against and notes a
  mismatch on the desktop rather than leaving missing sessions unexplained.

- The autologon vulnerability takes the account it signs in as, from a user
  picker in the vulnerability settings, through the new `autologon_user` setting.
  A domain account is signed in as that domain, since the compiler splits the
  `NETBIOS\user` the picker writes into the two values Winlogon wants, and the
  cleartext password left in the registry is that account's real deployed
  password. The briefing's user activity table names whoever autologons, beside
  the bots. An unset picker keeps the previous behaviour, the built-in local
  administrator.

- A vulnerability settings list that holds more rows than fit, such as the access
  rights on a GOAD node or its linked-server logins, can be dragged taller by its
  bottom corner instead of being read through a fixed 180 pixel window. The height
  is remembered in that browser and carries to the next node and the next list, the
  way the side panel widths already do, and it is never part of a topology.

- The Windows operator box reports its operator kit to the jumpbox, and
  `verify.py stack` checks that it arrived complete. The Windows operator is the
  one host with no WinRM: Ansible never reaches it, so it appears in no PLAY
  RECAP, and a range could report a clean run, pass every front door and stack
  check, and still hand over an operator box with half its tooling missing, with
  the only evidence a file on a desktop someone had to RDP into. It now reports
  at the end of its boot script over ssh to the jumpbox, signing with a copy of
  the stack key that only SYSTEM can read, and reports under its canvas node
  name rather than the cloud's own computer name, which matches nothing in the
  export. The report is best effort: it is guarded on an ssh client existing,
  retried for a jumpbox that may not be ready yet, and never touches the boot
  script's exit code, so a missing report is a note rather than a failure.

- `verify.py stack` checks that the activity bots actually run. A bot that
  silently never runs leaves a range looking right and behaving wrong: nothing
  in memory to steal, nothing to coerce or capture, and the operator blames
  their own tooling rather than the range. For every host the export says should
  be running one, the scheduled task now has to exist, run as the user the
  topology named, and have last finished cleanly. The expectation is read from
  `host_vars`, so it follows whatever was asked for rather than a fixed list,
  and a schedule bot with no user is expected to run as SYSTEM, which the role
  does deliberately to leave no credential on the host. Two task results are
  reported rather than passed or failed: 267009, caught mid run, and 267011, not
  yet run, which is normal right after a deploy but is also what a missing batch
  logon right looks like.

- Every cloud provider now checks the account before Terraform starts, instead
  of letting a no arrive partway through an apply. Azure has done this since
  0.10.0; AWS and GCP now ship the same kind of check in the export, run as the
  first phase of a deploy, and stop before anything is created. A half built
  range is the expensive failure: Terraform makes what it can and leaves it
  running, so the operator has to work out what to delete before trying again.
  On AWS it counts Elastic IPs, which is the limit a range meets first and the
  easiest to miscount, because every NAT gateway holds one as well as every
  public host, so a two network offense range spends five of the default five on
  its own. It also counts running on-demand vCPUs net of what is already
  running, since a second range is the case that bites, and checks the IAM
  actions the auto-stop schedule needs, which `AmazonEC2FullAccess` does not
  grant and which would otherwise fail the apply at its last resource. On GCP it
  checks the global `CPUS_ALL_REGIONS` quota, which is the real gate and which
  another region does not escape, the regional CPU and address quotas, and the
  APIs the generated code needs, since Terraform does not enable them. Both are
  read only, both ship in the export and run on their own as
  `python aws_preflight.py .` or `python gcp_preflight.py .`, and a check that
  cannot run is a warning rather than a stop, so an unreadable quota never
  blocks a deploy that would have worked. `REDSTACKPRO_SKIP_PREFLIGHT=1` skips
  them, as on Azure.

### Fixed

- An Azure range with two networks no longer fails its own apply. Azure holds a
  virtual network in `Updating` for the length of a subnet write and refuses to
  peer a network that is not `Succeeded`, and the generated peering named only
  the two networks, so Terraform was free to create it beside a subnet that was
  still being written. A live apply died with
  `ReferencedResourceNotProvisioned` and an immediate re-run, with nothing
  changed, succeeded, which is what a race looks like. The peering now waits for
  every subnet on both sides. Only offense topologies are affected, since they
  are the ones with a second network.

- The Azure preflight uses a VM size the subscription can actually run, rather
  than stopping to ask for one. A fresh pay-as-you-go subscription is not
  offered the shipped defaults in `eastus2`, which failed a first deploy on a
  size the operator could not have known about in advance, and the preflight was
  already working out a set that fits in order to print it. It now applies that
  set, writes it to `terraform/zz-preflight-sizes.auto.tfvars`, which apply
  reads, and prints what it found and what it changed, including a memory
  shortfall when the only size with quota room is smaller. Deleting that file
  returns to the topology's own sizes. It substitutes only what a resize can
  fix: a size Azure does not list at all is a typo and still stops, because
  running something else would hide the mistake.

- `POST /validate` answers an unknown provider instead of crashing. The name
  reached the registry lookup and the `KeyError` surfaced as a 500, while
  `compile` had answered the same input with a message since it was written.
  That loop is the agent interface, so a typo now comes back as an invalid
  request naming the providers that do exist. A request with no provider still
  means skip the provider specific checks.

- The autologon vulnerability no longer ignores the account a range asked for.
  The role read a variable the compiler never set, so every deploy signed in the
  built-in administrator whatever the scenario wanted. This matters more since
  0.10.0, where the console sign-in option defers to the autologon user when it
  is ticked.

- The Windows operator box no longer seeds MobaXterm's saved sessions when
  MobaXterm itself failed to install, which was the one leftover that made a
  failed install look like a working one.

- The Windows operator box no longer reports a successful setup when part of its
  operator kit failed to install. The kit (MobaXterm, 7zip, Chromium, VS Code,
  Git) installs from Chocolatey at first boot, and the install loop checked
  nothing: a failed package was silent, the desktop still said
  `_SETUP-COMPLETE.txt`, and the boot wrapper still wrote its done marker, which
  stopped the next boot from retrying. A user deployed an offense range and found
  MobaXterm missing on a box that reported success. Each package now installs
  with up to three attempts and a growing wait, its presence is verified in the
  Chocolatey package library afterwards, and Chocolatey's own bootstrap is
  retried and checked the same way. When something still does not install, the
  desktop gets `_SETUP-INCOMPLETE.txt` naming the missing packages and the exact
  command that finishes the job, and the setup script exits non-zero so AWS and
  GCP leave the done marker off and retry on the next boot. On Azure, where the
  kit runs as a CustomScript extension whose exit code is the extension's result,
  the command deliberately exits zero so a transient download failure reports on
  the desktop instead of failing `terraform apply` for the whole range.

## [0.10.0] (2026-11-05)

### Added

- Azure is a supported provider and selectable in the canvas, alongside GCP and AWS.
  Validated live on Azure: the `minimalc2-cli` and full `redstack` offense stacks
  (Mythic, Sliver, and Adaptix teamservers, the collector, and the Windows and Kali
  operators) passed `verify.py doors` and `verify.py stack`, with Let's Encrypt on the
  redirector; the `minilab`, `goad-light`, and `goad-wazuh` defense ranges deployed
  clean and validated, including child domain promotion, the parent/child trust,
  MSSQL, and the Wazuh manager and agents. Full `goad` (both forests, the cross-forest
  trust, ADCS on ESSOS-CA, MSSQL) and `dracarys` (the KeePass vault, a Linux host
  joined to the domain) deployed clean and validated too. From an Azure offense range,
  a Sliver beacon launched as patient zero in full GOAD called back through the
  redirector, and the playbook checks for recon, AS-REP roasting, Kerberoasting, ADCS
  enumeration, and MSSQL impersonation ran through it.
- Azure leaves preview. With what 0.9.2 listed, an Azure export builds each range
  as one resource group (`resource_group` in `deploy.tfvars`), in `eastus2` by
  default, with VNet peering, a NAT gateway per VNet for egress from private hosts,
  and Network Security Group rules. Ingress fails closed as on GCP and AWS: the
  deploy stops until `operator_source_ranges` is set. The Kali operator starts from
  a Debian 13 image that the operator role converts to Kali, so no Marketplace plan
  acceptance is needed. As on GCP and AWS, the broadcast
  and multicast poisoning techniques (`llmnr_poisoning`, `nbtns_poisoning`,
  `responder`, `ntlm_relay`, `ldap_signing_off`) are not planted on Azure, whose
  network drops L2 broadcast and multicast; they are planned for Proxmox and ESXi,
  which are on the roadmap.
- Azure VM sizes per role. The defaults are AMD sizes: `Standard_D2as_v5`,
  `Standard_D4as_v5` for the SIEM, and the burstable `Standard_B2as_v2` for
  workstations.
  `deploy.tfvars` ships a commented `vm_sizes` map listing the topology's roles, and a
  partial map overrides only the roles it names.
- An Azure preflight. Before apply, `deploy.sh` runs `azure_preflight.py`, which ships
  in the export and also runs alone as `python azure_preflight.py .`. It is read only
  and checks that each VM size is offered and not restricted for the subscription in
  the region, the regional and per-family vCPU quotas, the public IP quota, and that
  the needed resource providers are registered. On a problem it stops before anything
  is created and prints a `vm_sizes` block that fits, the quota to raise, or the
  `az provider register` command. If it cannot reach Azure it warns and the deploy
  continues. `REDSTACKPRO_SKIP_PREFLIGHT=1` skips it.
- Azure lifecycle, out of preview with what 0.9.2 listed. `manage.sh status`,
  `start`, and `stop` run through the Azure CLI; `stop` deallocates the VMs, which
  halts compute billing, and the jumpbox keeps its public IP.
  `manage.sh teardown --force` deletes the whole resource group with
  `az group delete`. `status`, `start` and `stop` need `az` installed and logged
  in; without it, `teardown --force` runs `terraform destroy` alone and says so.
  `deploy.sh` works with either `az login` or a service principal in
  `ARM_CLIENT_ID`, `ARM_CLIENT_SECRET`, `ARM_TENANT_ID`, and `ARM_SUBSCRIPTION_ID`.
- Azure auto-stop, out of preview with what 0.9.2 listed, as a per-VM DevTestLab
  shutdown schedule (it needs `Microsoft.DevTestLab` registered, which the preflight
  checks). The schedule takes a Windows timezone id: common IANA names in the
  topology are translated, and any other IANA name is refused at compile.
- The generated DEPLOYMENT-GUIDE has a Quotas section for each cloud provider in both
  modes, and an Azure section on `vm_sizes` and the preflight.
- The validator checks every value against the topology schema (`SCH001`). A value
  that used to compile and then fail in Terraform or Ansible (a malformed CIDR,
  address, prefix, URI prefix or header name, an unknown option) now stops the
  export with a message that names the field and gives an example, and the Inspector
  marks that field.
- New validator checks: a subnet outside its network (`NET007`), a malformed domain
  FQDN or NetBIOS name (`DOM001`), the jumpbox certificate authority turned off while
  collector TLS, a Windows operator or OpenVPN needs it (`JMP002`), and Stop at plus
  Stop after in a timezone other than UTC (`STP001`) are errors. A jumpbox with no
  Guacamole portal (`JMP001`), C2 route ports or protocols the redirector does not
  serve (`FRT003`), recorded hardening (`HRD001`), external and tree root trusts
  (`TRU001`), ACL names or rights that do not resolve (`ACL001`) and services that
  nothing installs (`SVC001`) are warnings.
- Findings have an info severity, which never blocks an export: Windows 10 and 11
  boot Server 2022 on GCP and AWS (`CAP005`), and firewall and appliance hosts are
  not built (`SVC002`).
- With nothing selected, the Inspector shows Topology settings: auto-stop (on or
  off, Stop at a time or Stop after a number of hours, and the timezone, limited to
  the zones Azure can map when deploying to Azure), region, address range and
  description. A finding about the whole topology opens this panel.
- Structured editors in the Inspector:
  - Trusts: type, direction and transitive. A new trust is typed parent and child
    when one domain sits under the other, otherwise forest; external and tree root
    say they are not built yet.
  - Access rights: principal and target are picked from the domain's users, groups,
    computers and OUs, a name that does not resolve is flagged, a missing group can
    be added to the domain in one click, and the rights list holds only the rights
    that apply, each with its meaning.
  - gMSA accounts and group nesting, which used to show `[object Object]`.
  - Domain users show only the flaws that take effect, with Description, Password,
    SPNs, Delegate to and Weak password inputs where a flaw needs them.
  - Delegate to, on a user with constrained delegation and on a computer with
    constrained delegation (Kerberos only), is picked from the services the
    domain's Windows hosts run (CIFS, HTTP, HOST, LDAP on a DC, MSSQL where SQL
    Server runs), or typed by hand. Ticking the delegation fills in CIFS on the
    domain controller.
  - A range host's vulnerability settings are a form. Each ticked vulnerability
    lists the settings it reads, with a picker where a setting names a user, group,
    host, OU or SPN in the topology, written in the format its Ansible role expects:
    `DOMAIN\user` from any domain in the range, or the bare name where the role
    looks it up in its own domain. MSSQL linked servers are picked from the SQL hosts
    in any domain, and ticking the vuln fills in the other SQL hosts. Ticking Stored
    credential sets its target to `TERMSRV/` and the host's name. EXECUTE AS grants,
    linked server logins and planted files are edited as rows. The JSON editor stays
    below as Edit as JSON, in step with the form, for keys the form does not show.
  - The SPNs of a Kerberoastable user offer the domain's SQL Server and IIS service
    SPNs.
  - Every vulnerability setting has a plain label, with its `vulns_vars` key shown
    small beside it.
- Windows range hosts have a User activity section under Vulnerabilities: the
  logon bot, a scheduled task, the share-browsing bot, the relay bot and a saved
  credential, each written as one sentence with pickers. Ticking a line ticks its
  vulnerability, and the settings form points there instead of repeating the keys.
  The scheduled task offers what it does as a choice: stays logged on, runs a file,
  browses a share, fetches a web page, your own PowerShell or your own script. The
  canvas writes the PowerShell with safe quoting and reads an existing command
  back. On GCP, AWS and Azure the share-browsing and relay bots show disabled, with
  the reason.
- The DEFENSE-BRIEFING has a User activity table: each bot, who it runs as, what it
  does and how often, with the bots the provider cannot plant marked.
- A ticked host vuln that would plant nothing raises a validator finding: one
  declared where no role plants it (`RNG010`, e.g. `constrained_delegation` on a
  host instead of a user), one missing a required `vulns_vars` key (`RNG011`, e.g.
  `constrained_delegation_kerberos` with no `delegate_to`), and a `vulns_vars` that
  is not a JSON object (`RNG012`). They are warnings, except `RNG011` for a KeePass
  vault with no master password, which is an error. `RNG011` names the missing key
  as its field, so the finding shows next to that input.
- A domain takes a `groups` list for groups that only an access right names. The
  GOAD blueprints list theirs, so the domain controller creates them up front.

### Changed

- The logon bot (`rdp_scheduler`) logs on every 3 minutes by default, where it was
  every minute, and the interval is set per host in `vulns_vars.bot_interval_minutes`,
  a number in its User activity sentence. A value that is not a whole number from 1
  up runs at the default, one over 31 days (Task Scheduler's limit) runs at 31 days,
  and the canvas says so under the sentence. The DEFENSE-BRIEFING's User activity
  table shows the interval.
- `--provider` on `redstackpro compile`, `redstackpro validate`, and
  `python -m redstackpro.tools.registry` is checked against the registry, case
  insensitive, and an unknown name lists the valid providers instead of ending in a
  traceback.
- `manage.sh status`, `start`, and `stop` check that the cloud CLI (`gcloud`, `aws`,
  or `az`) is installed first, and exit nonzero when the call fails on any instance.
- The Export panel and the export's DEPLOYMENT-GUIDE say to extract the download to
  its own folder and run every step from there (the key command writes to `keys/`
  relative to it), and list the cloud CLI as a requirement. The Export panel gives
  the `winget` command that installs it when Deploy from is Windows, and a link to
  its install steps for macOS and Linux; the guide gives both.
- The Export panel's Windows note and the DEPLOYMENT-GUIDE say that `deploy.ps1` and
  `manage.ps1` are unsigned, so PowerShell's execution policy has to allow them.
- `deploy.sh` prints the AWS IAM note for any auto-stop, `after_hours` included, not
  only a fixed `at`.
- The `auto_stop.after_hours` schema description no longer says a re-apply moves the
  stop time. The stop counts from the first apply, then repeats daily at that time.
  Terraform keeps it in state (`time_offset.auto_stop`), so only recreating the
  range, or replacing that resource, moves it.
- The README and wiki say the AWS Kali Marketplace subscription is once per account,
  not per region.
- The Inspector labels fields and options in words (Public address, Windows Server
  2019, Let's Encrypt) while the stored values stay the same. An empty select names
  what it compiles to, such as "default (Windows Server 2022)". `public_address`
  is a checkbox and ports are number inputs. Fields that do nothing on the selected
  node are hidden, and a stored value on such a field is shown with the reason.
  A value that misses its format shows red as you type.
- Jumpbox services offer SSH and Guacamole. The VPN server follows Access mode
  alone, and a defense jumpbox runs none. Member server services are a checklist of
  what a role installs, and the role select says what the chosen role installs.
- The hardening picker is read only and says the controls are recorded but not
  deployed, since no role applies them yet. A host with recorded hardening shows
  "hardening off" on the canvas, and goad-wazuh's ws01 no longer claims hardening.
- A domain controller or a plain server dropped from the palette starts as Windows
  Server 2022 and a workstation as Windows 11 (the SQL Server, Web Server, File
  Server and AD CS presets start as Windows Server 2019), a jumpbox starts with the
  Guacamole portal, and the File Server preset plants an open SMB share.
- A KeePass vault with no master password is an error, since it fails the host's
  provisioning.
- The Export panel lists the `deploy.tfvars` fields to set for the selected
  provider, shows the login command to run, and opens `deploy.tfvars` first.
- `deploy.tfvars` explains each value and where to find it. `deploy.sh` stops
  early on an empty GCP project, an empty Azure subscription, or a zone outside its
  region, and suggests your public IP when `operator_source_ranges` is unset.
- The DEPLOYMENT-GUIDE says when the range stops itself and how to change it, what
  to confirm for the provider, and how to enable the GCP Compute Engine API.
- The deploy needs Python 3.8 or newer on your machine, and the guide, README,
  wiki and Export panel now all say so. Ansible runs on the jumpbox. Running
  redStackPRO from source still needs 3.11.
- An Azure range's resource group defaults to `{prefix}-{topology name}-rg`, and
  the preflight stops when that group already exists outside this range's state.
- The redStack, Harbor and GOAD-Wazuh blueprints are named as their picker cards
  (`redStack`, `Harbor`, `GOAD-Wazuh`), where they were "redStack default
  blueprint", "Harbor two domain forest" and "GOAD + Wazuh + WS01". The name titles
  the DEPLOYMENT-GUIDE and the briefing, is what teardown asks you to type, names
  the download, and sets the Azure default resource group: `off-redstack-rg`,
  `def-harbor-rg` and `def-goad-wazuh-rg`.
- The DEFENSE-BRIEFING shows Defender as off unless `defender_enabled` is set, and
  marks vulns the target provider cannot carry. Blueprint descriptions say poisoning
  is not planted on GCP, AWS or Azure.
- The provider picker marks Proxmox and ESXi "roadmap", where it said "pending", and
  its tooltip says each is on the roadmap and not yet supported. The deploy-failure
  issue template lists gcp, aws and azure.
- The prefix field accepts 1 to 8 lowercase letters or digits starting with a
  letter and explains the 15 character limit. The topology name field has a
  placeholder, and an emptied name or prefix goes back to its previous value. The
  line role picker and Connections offer only the lines two nodes can carry, with
  plain labels and full host names.
- The deploy target is saved with the topology (`provider`) and comes back on
  reload, and the Download button names it.
- GOAD extensions follow the blueprint a topology started from (`blueprint`), so
  renaming it or saving a copy keeps them available.
- The canvas legend uses the Inspector's line names, and info findings are counted
  and listed apart from warnings.
- The palette and the side panel can be dragged wider or narrower from their inner
  edge (double-click resets, arrow keys work on a focused handle), and the widths
  are kept in the browser. Both open at their widest, scaled down on a narrower
  screen so the canvas keeps at least 480 pixels. Inspector and Export share one
  width, so switching tabs no longer resizes the panel.
- The header wraps onto a second row when its controls do not fit, where it used to
  push the whole page into a sideways scroll.
- `deploy.sh` output is laid out to be followed at a glance. It opens on a title box
  naming the topology, provider and region, prints numbered phases (`[1/7]` to
  `[7/7]`, or eight on Azure with the preflight first) that each end on an `ok` line
  with a short result, and ends on a `DONE` box (portal, logins command, the ssh line
  to watch provisioning, the expected time, the log path) or a `FAILED` box naming
  the phase, the reason and the exit code. The exit codes are unchanged. Run from
  `deploy.ps1`, the box writes Windows paths
  (`keys\id_ed25519`).
- The deploy log ends on `result: ok` or `result: FAILED (exit N) in phase ...`, so a
  log attached to an issue records how the run ended. The version and system header
  goes to the log only.
- `~/provision/run.log` on the jumpbox gives each stage a heading, leaves out skipped
  hosts and task banners with nothing else under them, marks failed tasks with `!!`,
  and ends on `RUN EXITED` followed by the last PLAY RECAP line for every host. Every
  line Ansible printed is in `~/provision/run-full.log`. The `RUN EXITED ok=<0|1>`
  and `PLAYBOOK SUCCEEDED` lines are still there for anything that greps for them.
- Noise removed from the deploy: the debconf frontend warnings (sudo dropped
  `DEBIAN_FRONTEND`), pip's warnings that `~/.local/bin` is not on PATH, one
  `filled ...` line per inventory file (now one count line; `python tf_inventory.py`
  still lists the files), the Azure preflight table on a pass (now one summary line;
  `python azure_preflight.py .` prints the table), tar's "time stamp in the future"
  warnings, and "No screen session found." on a first deploy.
- A new workstation (`wks`) defaults to Windows 11: the canvas seeds `windows_11`,
  and a workstation with no `os` compiles to it (a `dc` or `srv` stays Windows Server
  2022). GCP and AWS still boot Windows Server 2022 for it (`CAP005`). On Azure that
  is the `windows-11` Marketplace image, SKU `win11-26h2-pro` (the 23H2 SKU the
  earlier mapping named is no longer offered).
- Windows 10 is marked past end of support (Microsoft ended it on 2025-10-14). The
  Inspector lists it as "Windows 10 (past end of support)" with the date under the
  picker, and a host set to `windows_10` on Azure, Proxmox or ESXi gets an info note
  (`CAP006`) that never blocks an export. The stored values are unchanged.
- The shipped blueprints' Windows 10 workstations are Windows 11: `ws01` in
  `goad-wazuh`, `ws` in `minilab`, `client` in `sccm` and `fr-wks01` in `harbor`, and
  the ws01 extension's workstation. Their solution pages say so.
- On Azure, the DEPLOYMENT-GUIDE (when the topology has a Windows 10 or 11 host) and
  the README note that Microsoft licenses Windows client VMs on Azure only for
  customers with a qualifying license, and that redStackPRO does not set
  `license_type`, so license eligibility is the user's to confirm.
- `manage.sh` and `manage.ps1` with no command, `help`, `-h` or `--help` print a help
  screen for the export: the range name, provider, region, and the resource group or
  GCP project (read from `deploy.tfvars`) or the AWS profile (from `AWS_PROFILE`),
  each command and what it does on that provider (what still bills after `stop`,
  what `teardown --force` deletes
  first), the auto-stop schedule, and the CLI and login it needs. Usage and examples
  are written as `.\manage.ps1` when run from PowerShell and `bash manage.sh`
  otherwise. An unknown command or option prints the screen and exits 1. On Proxmox
  and ESXi it says only `teardown` is available.
- `teardown` shows what it is about to delete and asks for the range name (or `yes`)
  first, and any other answer deletes nothing. `--yes` skips the question, in either
  order with `--force`. `manage.ps1` asks with Read-Host. `manage.sh` asks only on a
  terminal; without one and without `--yes`, it stops and deletes nothing, so a
  script cannot hang on the question.
- `manage.sh status` prints one table for the range (one `az vm list` or
  `gcloud compute instances list` call) instead of a table per VM. AWS `status`,
  `start` and `stop` pass the region from `deploy.tfvars`, so a different AWS CLI
  default region no longer misses the instances.
- `deploy.sh` and `manage.sh` share one look. Both open on a redStackPRO wordmark
  (`deploy.sh` and the `manage.sh` help) and a title box with the range name,
  provider and region; the `manage.sh` box adds the resource group, project or
  profile, and the `deploy.sh` box the log path. The help lists COMMANDS and
  EXAMPLES in sections, wraps descriptions to the box width and never splits a
  command in parentheses. `status`, `start`, `stop` and `teardown` open on the same
  box (`status` shows the portal address in it; `manage.sh teardown --yes` skips it
  with the question), `teardown` steps print like deploy phases without the
  numbers, and teardown ends on a `DONE` or `FAILED` box.
- Colour on the terminal: red rules and wordmark, bold phase lines, green `ok` and
  `DONE`, red `FAILED` and failure reasons, yellow notes and warnings, cyan commands.
  It is on when the output is a terminal, or when `deploy.ps1` or `manage.ps1` see a
  console that renders it. `NO_COLOR` turns it off, and output to a file or a pipe
  gets none. The deploy log stays plain text.
- terraform's output is condensed on screen for `deploy.sh` apply and `manage.sh
  teardown`: the plan line, one line per finished resource with its time and its
  name and kind (`+  1m55s  smk-wks01/redstackpro-winrm (virtual machine extension)`),
  an error block in full and a warning's title. A 47-resource Azure apply prints 48
  lines instead of about 1220. Everything terraform printed is still in the deploy
  log, and teardown writes its own `logs/teardown-<UTC>.log`, named in its closing
  box.

### Removed

- `SECURITY.md`. Security reports go to GitHub issues.
- Firewall and Appliance from the palette, which were never built. Topologies that
  already have them still open, and the briefing lists them as not built.
- The certificate source `provided`, and the Splunk collector sink and SIEM product,
  as choices: the schema refuses them (`SCH001`). None of them could deploy: there
  was no way to supply the certificate or the Splunk download. The schema version
  stays 0.7.0, so a saved topology that still uses one now fails `SCH001`: set the
  certificate source to `letsencrypt` or `self_signed`, the sink to `opensearch` or
  `elasticsearch`, and the SIEM product to `wazuh` or `elk`.

### Fixed

- The canvas is dark, but native form controls were drawing in their light variant:
  a selected auto-stop radio on a locked blueprint looked unselected, the auto-stop
  "stop at" clock icon was invisible, and some Inspector text inputs rendered white.
  The app now declares a dark `color-scheme`, so the controls render dark to match.
- On Windows, the `ssh` commands the deploy prints failed when the key in `keys\` had
  been copied in rather than made with `ssh-keygen`: the copy takes the folder's
  permissions, and Windows ssh refuses a key other accounts can read. `deploy.ps1` now
  sets such a key to you, SYSTEM and Administrators only, and the deploy says so.
- A portal tile for a domain controller could not sign in. It used the operator
  account, which does not survive promoting the server to a domain controller. A
  domain controller's tile now signs in as the domain's Administrator, the account
  provisioning itself uses.
- The deploy log held terraform's colour escape codes (over a thousand lines of
  them in a plan of about 50 resources). `deploy.sh` now writes the log through a
  filter that removes escape codes, so the file attached to an issue reads as text.
- `manage.ps1 status`, `start` and `stop` work from Windows on Azure and GCP. Python
  and gcloud on Windows end lines with `\r\n`, and Git Bash kept the `\r` on each VM's
  resource group or zone, so every call failed (Azure answered Bad Request). The GCP
  `teardown --force` sweep had the same fault and failed silently.
- The stored credential (`stored_credential`) is planted. The plant script was written
  by the admin account into `C:\Windows\Temp`, which the vault owner's scheduled task
  could not read, so no credential was ever saved and the role still reported a
  change. The owner is now granted read on the script, the task fails if the
  credential was not saved, and the script, which holds the password, is deleted.
- Windows 10 and 11 workstations on Azure, Proxmox and ESXi ran none of their user
  activity bots (the logon bot, the scheduled task, the poisoning bots), and the stored
  credential was never saved. A client edition of Windows starts a user's scheduled
  task only after someone has signed in at the console since boot, and on a VM nobody
  does. The host's bot user is now signed in at the console at every boot, with the
  password kept as an LSA secret rather than in the Winlogon registry key, and the host
  reboots once when that is first set. The DEFENSE-BRIEFING and the canvas list the
  sign-in for that host. Server editions, and GCP and AWS workstations, which boot
  Windows Server 2022, are unchanged.
- SMBv1 (`smbv1`) is on after the deploy. Enabling the feature needs a reboot before
  the server offers the dialect, and the role never rebooted. It now reboots when the
  server still reports SMBv1 off.
- The downloaded zip stamps its files with the browser's local time. The server
  clock is UTC in the Docker image and unzip reads zip times as local time, so files
  extracted in a US timezone were hours in the future. The jumpbox also extracts the
  Ansible tree with `tar -m`, so the file times on the operator's machine no longer
  matter there.
- `manage.ps1` forwards every argument to `manage.sh`, so
  `.\manage.ps1 teardown --force` works on Windows.
- `verify.py stack` reaches a defense range's jumpbox at its public address rather
  than its private one.
- `verify.py stack` finds the SSH key where `deploy.sh` does (`--key` or
  `REDSTACKPRO_SSH_KEY`, then the one key in `keys/`, then `~/.ssh/id_ed25519`), and
  when SSH cannot get in it says so once instead of reporting every check as failed.
- Windows hosts whose image ships a .NET Framework older than 4.8 (Azure's Windows
  Server 2019 ships 4.7.2) get 4.8 installed before chocolatey, which needs it, on the
  MSSQL and KeePass vault paths.
- A failed MSSQL install names the missing service in its error again. A PowerShell
  variable had shadowed the service name.
- `rsp-launch-beacon`, the headless patient-zero launch on a range jumpbox, works for
  a Domain Users patient zero. It grants that user batch logon and read on the staged
  beacon, which a scheduled task needs, and fails with the task's result when the
  beacon does not start. Before, it reported success with nothing running.
- The jumpbox's Guacamole schema check retries through the Postgres container's
  first-start restart instead of failing the jumpbox play on "database system is
  shutting down".
- An export's static module read refuses a provider name that is not a bare name, so
  it can never read outside the bundled module tree.
- The `deploy.sh` refusal for a stop time too close to the build points at the daily
  stop time (Topology settings > Auto-stop in the canvas), the only setting it
  applies to, instead of saying to recompile.
- The Inspector edits `vulns_vars` as a settings form, with Edit as JSON below it
  (see Added), where it used to show `[object Object]` and save typed text as a
  string.
- A domain controller, server or workstation with no OS set was built as Windows
  but provisioned as Linux. It now builds and provisions as Windows: Server 2022,
  or Windows 11 for a workstation.
- A host with no hostname uses its node id, and a domain with no NetBIOS name uses
  its first DNS label, uppercased. A domain controller with no hostname used to fail
  at the rename step.
- A trust with no type built nothing. It now becomes parent and child when one
  domain sits under the other, otherwise forest. A child domain promotes into its
  parent whichever way the line was drawn, a trust with no direction is two way
  (it used to build one way only), and forest trusts honour an inbound direction.
- Firewall and appliance nodes no longer stop provisioning of the whole range. Their
  Ansible roles did not exist; they are now left out, and the briefing lists them as
  not built.
- The access rights ForceChangePassword and AddMember were skipped at apply. They
  now map to rights the script applies, as does WriteSPN.
- The account flaws password in description and reversible encryption take effect,
  kerberoastable accounts use their own SPNs, disabled accounts stay disabled, and
  re-running a constrained delegation account no longer fails.
- nha plants its linked server and harbor plants its stored credential. The stored
  credential task grants its owner batch logon first, which a Domain Users owner
  needs for the task to run.
- Loading a shipped blueprint no longer renames its hosts (redStack's `ops-sub01`
  became `mgmt-sub02`) or marks it unsaved.
- Stop after with a timezone other than UTC fired at the UTC clock time read in that
  timezone, hours off the requested stop. It is now scheduled in UTC, so the range
  stops the given number of hours after apply whatever timezone the topology names.
- A comma typed into a list field was deleted, so a second entry could only be
  pasted.
- A box on the canvas with contents but no stored size was drawn at least 420 by
  260, so in dracarys, minilab, nha and sccm a domain covered the jumpbox or the
  domain below it. Such a box now takes the height of its contents and keeps the
  420 width so its header reads; an empty one keeps 420 by 260 as a drop target.
- The bots that run as a domain user (the logon bot, the scheduled task, the
  share-browsing bot and the relay bot) grant that user Log on as a batch job before
  creating their task. An ordinary domain user lacks that right, so the task never
  ran, and nothing reported it.
- The scheduled task bot's default task name is `schedule_bot`. It shared
  `connect_bot` with the logon bot, so a host with both kept only one.
- The `deploy.sh` check that a build has time to finish before its auto-stop
  measured to the stop time in UTC on Windows. Python there has no timezone
  database unless `tzdata` is installed, and the check read any IANA zone as UTC,
  so a deploy at 12:34 New York time with an 18:00 `America/New_York` stop was
  refused as 25 minutes away. The export now carries the zone's UTC offset, taken
  at export, and the check uses it when Python cannot load the zone. redStackPRO
  depends on `tzdata`, so the compiler can always resolve the zone.
- A deploy started with `deploy.ps1` printed its override and recovery commands in
  bash form (`REDSTACKPRO_MIN_STOP_LEAD=0 bash deploy.sh`,
  `bash manage.sh teardown --force`), which fail at a PowerShell prompt or run WSL's
  bash. From `deploy.ps1` they are now written for PowerShell
  (`$env:REDSTACKPRO_MIN_STOP_LEAD = '0'; .\deploy.ps1`,
  `.\manage.ps1 teardown --force`), the Azure preflight's override included, and
  each sits alone on its own line.
- The `DONE` box split the command that watches provisioning over two lines, so a
  user who copied the first line got an interactive ssh session and then ran
  `tail -f` in PowerShell, and `tail -f` never returned once the run was over. It
  is now one line, `ssh -i keys\id_ed25519 blueop@<jumpbox> rsp-watch`, with the
  key path in the form of the shell the deploy ran from. `rsp-watch` follows
  `~/provision/run.log` and returns when the run ends, exit 0 for
  `RUN EXITED ok=1`. Every command the deploy
  prints, in the `DONE` box and in the reasons it stops (the cloud sign-in, an empty
  `project` or `subscription_id`, a missing key, an unregistered Azure provider),
  sits alone on its own line under a label that says to run it.
- `manage.sh teardown --force` on GCP and AWS deleted every redStackPRO instance in
  the project or region, so a team running several ranges there lost all of them.
  Every GCP and AWS instance now carries a `redstackpro_deploy` label or tag, a
  random id Terraform keeps in that deployment's state, and the sweep deletes only
  the instances in this deployment's state and those carrying its id, which still
  finds one an interrupted apply created but never recorded. With no state it
  deletes no instance. The help screen, the teardown summary and the
  DEPLOYMENT-GUIDE say so.
- The Windows key command in the Export panel, the DEPLOYMENT-GUIDE, the README and
  the wiki no longer passes `-N ''`. Windows PowerShell 5.1 drops an empty argument,
  so ssh-keygen stopped and wrote no key. It is
  `ssh-keygen -t ed25519 -f keys\id_ed25519`, with Enter pressed twice for no
  passphrase, and the `deploy.sh` missing-key hint gives that form when run from
  `deploy.ps1`.
- On AWS, the README, the wiki and the `deploy.sh` note say that AmazonEC2FullAccess
  does not cover auto-stop, which every shipped blueprint turns on, and list the IAM
  and EventBridge Scheduler permissions it needs to create, read and delete its role
  and schedule.
- The DEPLOYMENT-GUIDE no longer tells you to install Ansible (it installs itself on
  the jumpbox), and the briefings give the lab password command as
  `terraform -chdir=terraform output -raw lab_password` and the jumpbox ssh line
  with `-i keys/id_ed25519`, so both run from the export folder.
- The offense briefing's Hosts table listed bare node ids and each redirector's
  private address. It now uses the deployed names (`off-...`) and the redirector's
  public address, the one its DNS A record points at.
- `verify.py` without PyYAML stopped with a Python traceback and exit 1, the code for
  a failed check. It now says to install PyYAML and exits 2, could not run.
- Peering findings (PEER001 to PEER003) showed in the canvas as a bare code with no
  family. They now read Peering, like every other family.
- The palette's Generic teamserver dropped a Mythic teamserver (`myth-ts01`), though
  its tooltip offers one with no preset C2. It now drops a plain Debian host with no
  C2 installed and no control port (`c2` set to `none`, id `ts01`). Mythic, Sliver
  and Adaptix stay their own palette items.
- The `minilab` DC's `connect_bot` reaches `ws` with
  `Invoke-Command -Authentication Credssp` as alice, as the DRACARYS bot does, so
  CredSSP delegates her credential to `ws`. It mapped `\\ws\C$`, an SMB logon that
  delegates nothing, so the lab's CredSSP step had no credential to recover.
- `redstackpro compile -o` deleted its folder before writing, so compiling into the
  folder of a deployed range removed its key and its Terraform state. It now refuses
  a folder that holds `terraform/terraform.tfstate` or a key in `keys/`, and says to
  pick a new folder or pass `--force`. A folder with neither is still replaced.
- The redirector's decoy asset fetch named version 0.4 and redstackpro.dev in its
  user agent. It sends
  `redStackPRO/<package version> decoy-asset-fetch (+https://redstackpro.com)`, with
  the version passed in at deploy time so it tracks the release.

## [0.9.2] (2026-11-04)

### Fixed

- Leaving `ssh_public_key` empty in `deploy.tfvars` now works, as 0.9.1 described.
  The derived key was exported as a `TF_VAR_` environment variable, which Terraform
  ranks below the copied `terraform.tfvars`, so the empty value won and the run
  stopped at variable validation. The derived key is now written to
  `terraform/zz-derived.auto.tfvars`, which Terraform loads last, and the file stays
  so a later teardown still has it.
- The tagged 0.9.1 source predates the redirector DNS reminder fix listed under
  0.9.1 (the published 0.9.1 image carried it). 0.9.2 carries it in both.
- The Kali operator role installs `gnupg` before adding the Kali apt repository, so it
  provisions on a minimal Debian base that ships without it.

### Changed

- Azure provider work toward a later release: VNet peering, the offense firewall
  rules, NAT gateway egress, fail-closed ingress, a credential preflight that accepts
  `az login` or a service principal, `manage.sh` status/start/stop and
  `teardown --force` on Azure, Gen2 Windows images, and IANA timezones for auto-stop.
  Azure is still preview and not selectable in the canvas.
- The generated DEPLOYMENT-GUIDE covers recovering from an interrupted deploy with
  `manage.sh teardown --force`.

## [0.9.1] (2026-10-03)

### Fixed

- The redirector DNS reminder no longer aborts the deploy. It resolves the cover
  hostname to compare against the new public IP; on a name that does not resolve yet
  (the normal first deploy) that lookup failed under `set -e` and killed the run right
  after apply. The lookup is now guarded, so the deploy continues and prints the A
  record to set.
- Jumpbox SSH no longer stalls on a fresh deploy. A new jumpbox answers port 22
  before cloud-init writes the operator key, so the key was briefly refused and ssh
  dropped to a password prompt. SSH is now non-interactive (BatchMode) and the
  connection retries until cloud-init finishes. (#2)
- SSH key permissions on Windows drives. A key on a WSL-mounted drive reports 0777,
  which StrictModes rejects, dropping the deploy to password auth. The deploy now
  connects with a 0600 copy on a real filesystem, and skips that copy on Git Bash.
- deploy.sh now stops at the real error when a step fails. It had no top-level
  `set -e`, so a failed `terraform apply` ran on and ended on a misleading "unfilled
  address placeholders remain"; it now aborts at the failure with its own message,
  and empty terraform outputs no longer provision a blank credential or an empty host.
- Interrupting a deploy no longer leaves instances teardown cannot remove.
  `manage.sh teardown --force` sweeps the range's instances (ones an interrupted
  apply created but never wrote to state) so `terraform destroy` can finish.

### Changed

- deploy.sh derives `ssh_public_key` from your private key when the tfvars field is
  left empty, so you no longer copy the public half in by hand.
- `operator_source_ranges` now ships unset and fails closed (it was `0.0.0.0/0`); the
  deploy stops until you set it, so a range is never exposed by default.
- AWS deploys check credentials (`aws sts get-caller-identity`) before apply and flag
  Elastic IP / vCPU quota and the Kali Marketplace subscription up front, rather than
  failing late.

### Added

- `verify.py` ships at the root of every export. `python verify.py doors .` checks
  the redirector front doors from outside, `python verify.py stack .` checks the
  range over SSH from the jumpbox, and `--plan` lists the checks without running them.
- `rsp-check`, an on-box redirector check at `/usr/local/sbin/rsp-check`
  (`sudo rsp-check`), confirms the C2 path from the redirector itself.
- The generated `OFFENSE-BRIEFING.md` now carries the C2 payload recipe: callback
  domain, gating header, and URI-prefix route per redirector.
- The canvas shows the running server version under the wordmark, read from the
  API health endpoint.

### Thanks

- V.S., for the deploy logs and reports behind the SSH fixes.

## [0.9.0] (2026-09-28)

Initial public release.

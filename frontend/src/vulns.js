// The catalog of misconfigurations, attack paths, and CVEs a person can plant on
// a range host (a host's overlay.vulns is a list of these ids). It is a menu for
// building a custom lab, not just for the GOAD templates.
//
// Deliberately scoped and grounded in GOAD. Rather than invent techniques, each
// entry maps to how GOAD actually plants it: an Ansible role in its vulns library
// (see d:/tmp/GOAD/ansible/roles/vulns) or a property on the account/host. The
// `goad` field names that mechanism, which is also what range compilation will
// wire (see 0050). This is a common starting set of ~20; it grows as the range
// work does. The schema keeps vulns as free strings, so adding one needs no
// schema change. See 0047 and 0049.

export const VULN_CATALOG = [
  {
    group: "AD CS",
    items: [
      { id: "esc1", label: "ESC1", blurb: "Misconfigured certificate template lets an enrollee supply any subject.", goad: "adcs_templates" },
      { id: "esc2", label: "ESC2 (Any Purpose EKU)", blurb: "A template with the Any Purpose EKU lets a low-priv enrollee obtain a cert valid for anything, including client auth.", goad: "adcs_templates" },
      { id: "esc3", label: "ESC3 (enrollment agent)", blurb: "A template with the Certificate Request Agent EKU lets a low-priv user enroll on behalf of a privileged user.", goad: "adcs_templates" },
      { id: "esc4", label: "ESC4 (template ACL)", blurb: "A principal has write control over a certificate template's ACL.", goad: "adcs_templates" },
      { id: "esc5", label: "ESC5 (PKI object ACL)", blurb: "A low-privileged principal has write control over the PKI's own AD objects, including the store of CAs the forest trusts to authenticate.", goad: "adcs_templates" },
      { id: "esc6", label: "ESC6 (SAN in any request)", blurb: "The CA honors a requester-supplied SAN for any template (EDITF_ATTRIBUTESUBJECTALTNAME2).", goad: "adcs_ca" },
      { id: "esc7", label: "ESC7 (CA role)", blurb: "A low-privileged user holds the ManageCA / ManageCertificates role on the CA.", goad: "adcs_ca" },
      { id: "esc8", label: "ESC8 (web enrollment relay)", blurb: "AD CS web enrollment accepts relayed NTLM authentication.", goad: "adcs_templates" },
      { id: "esc9", label: "ESC9 (no security extension)", blurb: "A template issues certificates without the SID security extension, so the name in the certificate is all a DC has to go on.", goad: "adcs_templates" },
      { id: "esc10", label: "ESC10 (weak cert mapping)", blurb: "Weak certificate-to-account mapping lets a cert authenticate as another user.", goad: "adcs_esc10" },
      { id: "esc11", label: "ESC11 (unencrypted RPC enrollment)", blurb: "The CA's RPC enrollment no longer enforces encryption (IF_ENFORCEENCRYPTICERTREQUEST off).", goad: "adcs_ca" },
      { id: "esc13", label: "ESC13 (issuance policy → group)", blurb: "A template's issuance policy OID grants membership in a privileged group.", goad: "adcs_templates" },
      { id: "esc14", label: "ESC14 (weak explicit mapping)", blurb: "An account's altSecurityIdentities accepts any certificate carrying a given subject, which a requester-supplies-subject template hands you.", goad: "adcs_templates" },
      { id: "esc15", label: "ESC15 (EKUwu)", blurb: "A schema-v1 template lets a requester inject an application policy (client auth).", goad: "adcs_templates" },
      { id: "esc16", label: "ESC16 (no security extension, CA-wide)", blurb: "The CA omits the SID security extension from every certificate it issues, so every template behaves like ESC9 whatever it says.", goad: "adcs_ca" },
      { id: "shadow_credentials", label: "Shadow credentials", blurb: "Write to msDS-KeyCredentialLink to authenticate as the target.", goad: "adcs" },
    ],
  },
  {
    // These are account/computer properties, not host tasks. Kerberoasting and
    // AS-REP roasting are realized by flagging a DOMAIN USER (users[].flaws
    // kerberoastable / asrep_roastable, plus spns), which the dc role acts on;
    // the delegation ids are realized on a user (delegate_to) or a member
    // computer (member vulns). Declaring them in a host's vulns list is a no-op
    // that plants nothing -- set the user flaw / computer vuln instead. The goad
    // key (user:spn, user:no_preauth, computer:delegation) names the real
    // mechanism.
    group: "Kerberos",
    items: [
      { id: "kerberoasting", label: "Kerberoasting", blurb: "An SPN is set on a user account, so its hash can be requested and cracked. Realized as a user flaw (kerberoastable + spns), not a host task.", goad: "user:spn" },
      { id: "asreproasting", label: "AS-REP roasting", blurb: "Kerberos pre-authentication is disabled on the account. Realized as a user flaw (asrep_roastable), not a host task.", goad: "user:no_preauth" },
      { id: "unconstrained_delegation", label: "Unconstrained delegation", blurb: "The host may impersonate any user that authenticates to it.", goad: "computer:delegation" },
      { id: "constrained_delegation", label: "Constrained delegation (protocol transition)", blurb: "The account may impersonate any user to a set of services (T2A4D / use-any-protocol).", goad: "computer:delegation" },
      { id: "constrained_delegation_kerberos", label: "Constrained delegation (Kerberos only)", blurb: "The account may delegate to a set of services using Kerberos only.", goad: "computer:delegation" },
    ],
  },
  {
    group: "ACL abuse",
    items: [
      { id: "genericall", label: "GenericAll", blurb: "Full control over the target object.", goad: "acls" },
      { id: "genericwrite", label: "GenericWrite", blurb: "Write any non-protected attribute of the target.", goad: "acls" },
      { id: "writedacl", label: "WriteDacl", blurb: "Rewrite the target's DACL to grant yourself rights.", goad: "acls" },
      { id: "forcechangepassword", label: "ForceChangePassword", blurb: "Reset the target user's password without knowing the old one.", goad: "acls" },
    ],
  },
  {
    group: "Credentials",
    items: [
      { id: "gpp_password", label: "GPP cpassword", blurb: "A Group Policy Preferences password sits decryptable in SYSVOL.", goad: "credentials" },
      { id: "autologon", label: "Autologon credential", blurb: "A cleartext auto-logon password sits in the Winlogon registry key.", goad: "autologon" },
      { id: "password_in_description", label: "Password in description", blurb: "A credential is left in the account's AD description field.", goad: "user:description" },
      { id: "weak_password", label: "Weak / cleartext creds", blurb: "The account uses a weak, sprayable password.", goad: "user:password" },
      { id: "laps_read", label: "LAPS read", blurb: "Rights to read the local admin password LAPS stores on a computer.", goad: "acls" },
      { id: "stored_credential", label: "Saved credential (Credential Manager)", blurb: "A cleartext credential is saved in Credential Manager (cmdkey / TERMSRV).", goad: "credentials" },
      { id: "sysvol_secret", label: "SYSVOL script secret", blurb: "A logon script left in SYSVOL contains a hardcoded credential.", goad: "files" },
    ],
  },
  {
    group: "Coercion & relay",
    items: [
      { id: "llmnr_poisoning", label: "LLMNR poisoning", blurb: "LLMNR is enabled, so name resolution can be poisoned to capture hashes. The capture path is name-resolution poisoning, which needs a real broadcast/multicast domain, and every cloud VPC's SDN drops it. Not planted on GCP, AWS or Azure. Planned for Proxmox and ESXi, which are on the roadmap.", providers: ["proxmox", "esxi"], goad: "enable_llmnr" },
      { id: "nbtns_poisoning", label: "NBT-NS poisoning", blurb: "NBT-NS is enabled, the same capture path as LLMNR. The capture path is name-resolution poisoning, which needs a real broadcast/multicast domain, and every cloud VPC's SDN drops it. Not planted on GCP, AWS or Azure. Planned for Proxmox and ESXi, which are on the roadmap.", providers: ["proxmox", "esxi"], goad: "enable_nbt-ns" },
      { id: "smbv1", label: "SMBv1 enabled", blurb: "The legacy, unsigned SMBv1 protocol is left enabled.", goad: "smbv1" },
      { id: "ntlm_downgrade", label: "NTLM downgrade", blurb: "The host sends and accepts weak NTLMv1/LM, easy to relay or crack.", goad: "ntlmdowngrade" },
      { id: "ntlm_relay", label: "Relay bot (NTLM relay)", blurb: "SMB signing is left off so captured NTLM can be relayed. A privileged bot generates the authentication, but an attacker only receives it by poisoning the name it resolves. The capture path is name-resolution poisoning, which needs a real broadcast/multicast domain, and every cloud VPC's SDN drops it. Not planted on GCP, AWS or Azure. Planned for Proxmox and ESXi, which are on the roadmap.", providers: ["proxmox", "esxi"], goad: "ntlm_relay" },
      { id: "ldap_signing_off", label: "LDAP signing not enforced", blurb: "The DC does not require LDAP signing or channel binding, so coerced NTLM can be relayed to LDAP (RBCD / ESC8). The relay payoff needs a real broadcast domain (mitm6/WPAD) or an unpatched CVE-2019-1040 MIC, and a cloud VPC's SDN drops the broadcast/multicast this needs. Not planted on GCP, AWS or Azure. Planned for Proxmox and ESXi, which are on the roadmap.", goad: "ldap_signing", providers: ["proxmox", "esxi"] },
      { id: "responder", label: "Share-browsing bot (Responder)", blurb: "Broadcast name resolution is left open for a rogue responder. The capture path is name-resolution poisoning, which needs a real broadcast/multicast domain, and every cloud VPC's SDN drops it. Not planted on GCP, AWS or Azure. Planned for Proxmox and ESXi, which are on the roadmap.", providers: ["proxmox", "esxi"], goad: "responder" },
      { id: "ldaps", label: "LDAPS enabled (realism)", blurb: "The DC is given a certificate and serves LDAP over TLS (636). A defensive-posture / realism setting rather than a weakness: it forces LDAP tooling to speak LDAPS and shapes the enumeration path, matching labs that ship a real LDAPS endpoint.", goad: "ldaps" },
    ],
  },
  {
    group: "Delegation & privileged paths",
    items: [
      { id: "sid_history", label: "SID history injection", blurb: "A principal carries a privileged SID in its sIDHistory.", goad: "sidhistory" },
      { id: "adminsdholder", label: "AdminSDHolder ACL", blurb: "A principal has rights on AdminSDHolder, propagating to protected groups.", goad: "acls" },
      { id: "gpo_abuse", label: "GPO abuse", blurb: "A low-privileged principal can edit a linked Group Policy Object.", goad: "gpo_abuse" },
      { id: "rdp_scheduler", label: "Logon bot (RDP scheduled logon)", blurb: "A scheduled task performs an interactive logon whose credentials can be captured.", goad: "rdp_scheduler" },
      { id: "account_is_sensitive", label: "Sensitive account (not delegable)", blurb: "An account is flagged sensitive and cannot be delegated (a defensive tell in the path).", goad: "account_is_sensitive" },
      { id: "gmsa_readable", label: "Readable gMSA", blurb: "A group-managed service account's password can be retrieved by a non-admin principal.", goad: "gmsa" },
      { id: "anonymous_rpc", label: "Anonymous RPC / null session", blurb: "ANONYMOUS LOGON can read the domain object over RPC.", goad: "acls" },
    ],
  },
  {
    group: "Services",
    items: [
      { id: "mssql_linked", label: "MSSQL linked servers", blurb: "A linked-server chain lets a query hop between MSSQL instances.", goad: "mssql" },
      { id: "mssql_impersonation", label: "MSSQL impersonation", blurb: "EXECUTE AS lets a low-privilege login impersonate a higher one.", goad: "mssql" },
      { id: "iis_webshell", label: "IIS web shell", blurb: "A writable IIS app path allows a web shell.", goad: "permissions" },
      { id: "openshares", label: "Open share", blurb: "An unauthenticated / everyone-readable SMB share exposes files.", goad: "openshares" },
      { id: "writable_share", label: "Writable share / permissions", blurb: "Loose NTFS/share permissions let a low-privileged user write where they should not.", goad: "permissions" },
      { id: "disable_firewall", label: "Windows Firewall off", blurb: "The host firewall is disabled on all profiles, exposing services (SMB, WinRM, RPC) it would otherwise filter from the range.", goad: "disable_firewall" },
      { id: "run_as_ppl", label: "LSASS RunAsPPL", blurb: "LSA protection is on (RunAsPPL), a hardening tell that shapes the credential-access path.", goad: "enable_run_as_ppl" },
      { id: "printnightmare", label: "PrintNightmare (spooler)", blurb: "Point-and-Print policy lets a non-admin install a printer driver, loading attacker code as SYSTEM (CVE-2021-34527). Opt-in, not a cloud default: KB5005652 hardens the server-side driver install on a fully-patched build, so the live exploit needs a patch-baseline image.", goad: "printnightmare" },
    ],
  },
  {
    group: "Double-hop & bots",
    items: [
      { id: "enable_credssp_server", label: "CredSSP server", blurb: "The host accepts CredSSP auth, the receiving end of an unconstrained double-hop.", goad: "enable_credssp_server" },
      { id: "enable_credssp_client", label: "CredSSP client delegation", blurb: "The host delegates fresh credentials anywhere (AllowFreshCredentials wildcard).", goad: "enable_credssp_client" },
      { id: "schedule", label: "Scheduled task (user or SYSTEM)", blurb: "A recurring scheduled task runs as a user, leaving a session/credential to capture.", goad: "schedule" },
      { id: "keepass_vault", label: "KeePass credential vault", blurb: "A KeePass database is generated on the host holding a privileged credential, opened on a schedule (see Scheduled task) so its master password and contents are exposed to whoever holds the host. The vault entry's password is filled from a named lab user at deploy, so no secret is stored in the topology.", goad: "files" },
    ],
  },
  {
    group: "Lab markers",
    items: [
      { id: "administrator_folder", label: "Administrator desktop flag", blurb: "Drops a flag file on the local Administrator's desktop, as proof of reaching admin on this host. Host-provided marker, not an attack technique.", goad: null },
      { id: "directory", label: "Planted directory", blurb: "Creates a directory on the host (a staging folder or drop point a lab references). A marker, not an SMB share (see Open share for that).", goad: "directory" },
      { id: "files", label: "Planted files", blurb: "Drops file(s) with given content on the host: a note, script, or document left behind. The generic host file-plant.", goad: "files" },
    ],
  },
];

// The GOAD mechanism a vuln id maps to, or null when it is host-provided rather
// than a GOAD role. Range compilation reads this to pick the provisioning role.
export const VULN_GOAD = Object.fromEntries(
  VULN_CATALOG.flatMap((g) => g.items.map((i) => [i.id, i.goad]))
);

export const VULN_LABEL = Object.fromEntries(
  VULN_CATALOG.flatMap((g) => g.items.map((i) => [i.id, i.label]))
);

// The range providers a vuln id is exploitable on, or absent when it lands on
// every provider (the common case). A provider-restricted id is one whose
// payoff depends on something the provider's network model does or doesn't
// give the range (e.g. ldap_signing_off needs a real L2 broadcast domain, which
// only Proxmox/ESXi give a range; every cloud VPC's SDN drops broadcast and
// multicast). The compiler (redstackpro.ansible.VULN_PROVIDERS, kept in sync by
// tests/test_vuln_providers_sync.py) filters a host's declared vulns by this
// same map before planting them, so a template can declare an id everywhere and
// have it silently no-op on a provider it cannot land on; the canvas greys the
// checkbox the same way.
export const VULN_PROVIDERS = Object.fromEntries(
  VULN_CATALOG.flatMap((g) => g.items)
    .filter((i) => i.providers)
    .map((i) => [i.id, i.providers])
);

// The vulns_vars keys each technique reads, taken from its Ansible task. A
// required key is one the task cannot plant without (it is skipped, or for
// keepass_vault fails); `or` names a key that satisfies it instead. Every other
// key has a role default, given in `about`. A dotted key is nested. `example`
// feeds the one-line JSON (vulnParamsExample) and the placeholder of a typed
// input. The validator warns on a missing required key (RNG011) from its own
// copy, redstackpro.validate.VULNS_VARS_REQUIRED, which
// tests/test_vuln_params_sync.py keeps equal to the required keys here. One key
// per line: that test reads this block line by line.
//
// `label` is the plain name the form shows, and the input's accessible name, so
// it is unique across the block; one key two vulns read shares its label.
// `pick` names what the Inspector's form offers for the key, from the topology
// or a fixed list (vulnForm.js PICKS says the format each one writes). `input`
// shapes a typed key: number, multiline, lines (one per line) or files. A key
// with neither is one line of text.
export const VULN_PARAMS = {
  constrained_delegation_kerberos: [
    { key: "delegate_to", label: "Delegate to", required: true, pick: "spns", about: "SPNs this computer account may delegate to (Kerberos only).", example: ["CIFS/srv01.corp.local"] },
  ],
  gpo_abuse: [
    { key: "gpo_abuse.principal", label: "Can edit the GPO", required: true, pick: "bare_user", about: "User granted edit rights on the GPO. Domain controller only.", example: "samwell.tarly" },
    { key: "gpo_abuse.name", label: "GPO name", about: "GPO name. Default StarkWallpaper.", example: "StarkWallpaper" },
    { key: "gpo_abuse.link", label: "Linked to", pick: "ou", about: "Where the GPO is linked, as a distinguished name. Default the domain root." },
  ],
  autologon: [
    { key: "autologon_user", label: "Signs in as", pick: "domain_user", about: "Account signed in automatically, whose cleartext password lands in the Winlogon key. Default the built-in administrator.", example: "NORTH\\robb.stark" },
  ],
  rdp_scheduler: [
    { key: "bot_user", label: "Bot user", required: true, pick: "domain_user", about: "Domain user the logon bot runs as.", example: "NORTH\\robb.stark" },
    { key: "bot_interval_minutes", label: "Logon every (minutes)", input: "number", about: "How often the logon bot logs on, in minutes. Default 3.", example: 3 },
  ],
  responder: [
    { key: "bot_user", label: "Bot user", required: true, pick: "domain_user", about: "Domain user whose bot opens an unresolvable share every 2 minutes.", example: "NORTH\\robb.stark" },
    { key: "responder_target", label: "Share it opens", about: "UNC path the bot opens. Name a host that does not resolve, so the lookup falls through to LLMNR and NBT-NS. Default \\\\Bravos\\private.", example: "\\\\Bravos\\private" },
  ],
  ntlm_relay: [
    { key: "ntlm_relay_user", label: "Relay bot user", required: true, or: "bot_user", pick: "domain_user", about: "Privileged domain user the relay bot runs as, every 5 minutes.", example: "NORTH\\eddard.stark" },
    { key: "ntlm_relay_target", label: "Share it authenticates to", about: "UNC path the bot authenticates to. Name a host that does not resolve, so a poisoner answers and relays it. Default \\\\Meren\\Private.", example: "\\\\Meren\\Private" },
  ],
  stored_credential: [
    { key: "stored_credential.owner", label: "Vault owner", required: true, pick: "domain_user", about: "Domain user whose Credential Manager vault gets the credential.", example: "NORTH\\robb.stark" },
    { key: "stored_credential.username", label: "Saved account", required: true, pick: "domain_user", about: "Account the saved credential is for.", example: "NORTH\\robb.stark" },
    { key: "stored_credential.target", label: "Saved for", pick: "termsrv", about: "Credential target, TERMSRV/<host> for an RDP credential. Default TERMSRV/castelblack.", example: "TERMSRV/castelblack" },
  ],
  sysvol_secret: [
    { key: "sysvol_secret.account", label: "Account in the script", pick: "domain_user", about: "Account whose password is written into the script. Default svc-backup.", example: "NORTH\\robb.stark" },
    { key: "sysvol_secret.name", label: "Script name", about: "Script name under SYSVOL\\domain\\scripts. Default secret.ps1.", example: "secret.ps1" },
  ],
  writable_share: [
    { key: "permissions.path", label: "Folder to loosen", about: "Folder to loosen. Default C:\\inetpub\\wwwroot\\upload.", example: "C:\\inetpub\\wwwroot\\upload" },
    { key: "permissions.user", label: "Granted to", about: "Identity granted the rights. Default IIS_IUSRS.", example: "IIS_IUSRS" },
    { key: "permissions.rights", label: "Rights", pick: "fs_rights", about: "NTFS rights granted. Default FullControl.", example: "FullControl" },
  ],
  iis_webshell: [
    { key: "iis_webshell.path", label: "Upload folder", about: "Upload folder made writable and script-executable. Default C:\\inetpub\\wwwroot\\upload.", example: "C:\\inetpub\\wwwroot\\upload" },
    { key: "iis_webshell.user", label: "Worker identity", about: "Worker identity given full control. Default IIS_IUSRS.", example: "IIS_IUSRS" },
  ],
  schedule: [
    { key: "schedule.user", label: "Runs as", pick: "domain_user", about: "Domain user the task runs as. Unset runs it as SYSTEM, which leaves no user credential to capture.", example: "NORTH\\robb.stark" },
    { key: "schedule.command", label: "What it does", about: "PowerShell the task runs. Default Start-Sleep -Seconds 5.", example: "Start-Sleep -Seconds 5" },
    { key: "schedule.interval_minutes", label: "Every (minutes)", input: "number", about: "Repeat interval in minutes. Default 1.", example: 1 },
    { key: "schedule.name", label: "Task name", about: "Task name. Default schedule_bot.", example: "schedule_bot" },
    { key: "schedule.script_path", label: "Script path", about: "Where script_content is written, if set." },
    { key: "schedule.script_content", label: "Script body", input: "multiline", about: "Script body written to script_path." },
  ],
  keepass_vault: [
    { key: "keepass_vault.master_password", label: "Master password", required: true, about: "Master password of the generated vault. No default: the vault task fails without it.", example: "Vault-Pass-1" },
    { key: "keepass_vault.entry_password_user", label: "Entry password from", pick: "bare_user", about: "Lab user whose deployed password fills the entry. Default the shared lab password.", example: "drogon" },
    { key: "keepass_vault.entry_user", label: "Entry user name", pick: "bare_user", about: "Username stored in the entry. Default administrator.", example: "drogon" },
    { key: "keepass_vault.entry_title", label: "Entry title", about: "Entry title. Default domain-admin." },
    { key: "keepass_vault.db_path", label: "Vault file", about: "Vault file. Default C:\\vault.kdbx." },
  ],
  files: [
    { key: "files", label: "Files", required: true, input: "files", about: "Files to drop, each {name, content}.", example: [{ name: "notes.txt", content: "text" }] },
    { key: "files_dir", label: "Folder for the files", about: "Folder they land in. Default C:\\redstackpro." },
  ],
  directory: [
    { key: "directory", label: "Folders", input: "lines", about: "Folders to create, one per line. Default C:\\redstackpro\\staging.", example: ["C:\\staging"] },
  ],
  administrator_folder: [
    { key: "administrator_folder.name", label: "Flag file", about: "Flag file on the Administrator desktop. Default flag.txt.", example: "flag.txt" },
    { key: "administrator_folder.content", label: "Flag text", about: "Flag text. Default flag{<host>_owned}." },
  ],
  esc5: [
    { key: "esc5_principal", label: "Gets PKI write control", pick: "principal", about: "Who gets write control over the PKI objects. Default Domain Users. Any host in the domain may set it.", example: "ESSOS\\khal.drogo" },
  ],
  esc7: [
    { key: "esc7_manager", label: "Gets ManageCA", required: true, pick: "domain_user", about: "User granted ManageCA on the CA. Any host in the domain may set it.", example: "ESSOS\\viserys.targaryen" },
  ],
  esc13: [
    { key: "esc13_group", label: "Linked group", pick: "group", about: "Group the issuance policy links to. A name the domain does not have is created as an empty group. Default greatmaster. Any host in the domain may set it.", example: "greatmaster" },
  ],
  esc14: [
    { key: "esc14_target", label: "Mapped account", required: true, pick: "bare_user", about: "Account given the weak explicit mapping. Any host in the domain may set it.", example: "missandei" },
    { key: "esc14_subject", label: "Accepted subject", about: "Subject the mapping accepts. Default CN=rsp-esc14. Any host in the domain may set it.", example: "CN=missandei.esc14" },
  ],
  mssql_linked: [
    { key: "mssql_linked_targets", label: "Linked servers", required: true, pick: "sql_hosts", about: "SQL hosts added as linked servers, by FQDN.", example: ["sql02.corp.local"] },
    { key: "mssql_linked_logins", label: "Linked server logins", pick: "linked_logins", about: "Per linked server, a fixed remote login the link uses, each {target, remote_user, remote_password}. Default the caller's own login.", example: [{ target: "sql02.corp.local", remote_user: "sa" }] },
  ],
  mssql_impersonation: [
    { key: "mssql_execas_logins", label: "EXECUTE AS logins", pick: "execas_logins", about: "Extra login-level EXECUTE AS grants, each {login, target}. Without any, Domain Users may impersonate sa.", example: [{ login: "NORTH\\samwell.tarly", target: "sa" }] },
    { key: "mssql_execas_users", label: "EXECUTE AS users", pick: "execas_users", about: "Database-level EXECUTE AS USER grants, each {user, db, impersonate}." },
  ],
};

// The one-line JSON example for a vuln's parameters: every key that carries an
// example, nested on its dots. Null for a vuln that reads none.
export function vulnParamsExample(id) {
  const params = VULN_PARAMS[id];
  if (!params) return null;
  const out = {};
  for (const p of params) {
    if (!("example" in p)) continue;
    const parts = p.key.split(".");
    let at = out;
    for (const part of parts.slice(0, -1)) at = at[part] = at[part] || {};
    at[parts[parts.length - 1]] = p.example;
  }
  return JSON.stringify(out);
}

// The four ids that are really a domain-user flaw, not a host task (goad
// "user:*" above): kerberoasting, asreproasting, password_in_description,
// weak_password. Declaring one of these in a host's overlay.vulns is a no-op
// (RNG009); the host VulnPicker plants a matching flawed user on the host's
// joined domain instead. See rangeUsers.js plantAccountTechnique and
// Inspector.jsx VulnPicker. Derived from the catalog rather than listed twice,
// so it stays in sync if the catalog changes.
export const ACCOUNT_TECHNIQUE_IDS = new Set(
  VULN_CATALOG.flatMap((g) => g.items)
    .filter((i) => typeof i.goad === "string" && i.goad.startsWith("user:"))
    .map((i) => i.id)
);

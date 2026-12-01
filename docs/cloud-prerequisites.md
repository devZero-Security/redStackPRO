# Cloud prerequisites, in full

What a cloud identity has to be allowed to do, the quotas that stop a deploy, the
resource providers Azure needs registered, the sizes each provider offers, and
what each provider's preflight checks before it applies.

The operator guide covers the short version, the tools your machine needs and how
to log in to each cloud:
[Cloud Prerequisites](https://github.com/devZero-Security/redStackPRO/wiki/Cloud-Prerequisites).

## Cloud identity permissions

No provider's Terraform module creates an IAM role, a service account, or (on
Azure) a managed identity or role assignment for the export's own use (the one
exception is `auto_stop`, on AWS only, see below). The permissions your
identity needs map directly to the resource types the modules create.

### AWS

The AWS modules create:

- `aws_vpc`, `aws_internet_gateway`, `aws_subnet`, `aws_route_table`,
  `aws_route_table_association`, `aws_route`
- `aws_nat_gateway` and `aws_eip` (one per network that needs NAT, one per
  host that takes a public address: the jumpbox, and on the attack side, the
  redirector)
- `aws_security_group` and `aws_vpc_security_group_ingress_rule` (one group
  per host)
- `aws_instance`, plus the `aws_ami` data source used to resolve the image
- `aws_key_pair` (one per export, from your `ssh_public_key`)
- `aws_vpc_peering_connection` and `aws_route` (when a topology peers two
  networks, for example redStack's main network and its redirector network)

**Simple path:** attach the `AmazonEC2FullAccess` managed policy to the IAM
user or role you configure with `aws configure`, and grant the auto-stop
permissions below as well. AmazonEC2FullAccess covers every resource type above,
but not the auto-stop role and schedule, and every shipped blueprint turns
auto-stop on.

**Scoping a custom policy:** grant `ec2:*` (or the narrower set of
`Create`/`Describe`/`Delete`/`Modify` actions for VPCs, subnets, route
tables, internet gateways, NAT gateways, security groups, security group
rules, instances, key pairs, Elastic IPs, and VPC peering connections) on the
account and region you deploy into.

**The one exception, `auto_stop`.** If a topology sets an auto-stop (Stop at
a time, or Stop after a number of hours; every shipped blueprint stops 8 hours
after the first apply), the export also creates `aws_iam_role`,
`aws_iam_role_policy`, and `aws_scheduler_schedule` (an EventBridge Scheduler
schedule that stops the range's instances on a cron), each named
`<prefix>-auto-stop-<random suffix>`. Grant these in addition to the EC2
permissions above:

- to create them on the first apply: `iam:CreateRole`, `iam:PutRolePolicy`,
  `iam:PassRole`, and `scheduler:CreateSchedule`
- to read them on every later plan and re-run: `iam:GetRole`,
  `iam:GetRolePolicy`, `iam:ListRolePolicies`, `iam:ListAttachedRolePolicies`,
  and `scheduler:GetSchedule`, plus `scheduler:UpdateSchedule` when the stop
  time changes
- to delete them at teardown: `iam:DeleteRolePolicy`,
  `iam:ListInstanceProfilesForRole`, `iam:DeleteRole`, and
  `scheduler:DeleteSchedule`

This is deliberately the export's only IAM-touching resource; an identity that
cannot create roles fails the apply here, by name, rather than partway through
something broader. If your account restricts IAM role creation, turn auto-stop
off in Topology settings before you export, and the apply needs nothing beyond
EC2.

### GCP

The GCP modules create:

- `google_compute_network`, `google_compute_subnetwork`
- `google_compute_router` and `google_compute_router_nat` (one pair per
  network segment that needs NAT)
- `google_compute_address` (a reserved static IP for the jumpbox, and for a
  redirector on the attack side)
- `google_compute_instance`
- `google_compute_firewall` (one set per segment, plus intra-segment rules)
- `google_compute_network_peering` (when a topology peers two networks)
- `google_compute_resource_policy`, GCP's own auto-stop schedule, when a
  topology sets one. Unlike AWS this is a Compute Engine resource, not an
  IAM one, so it needs no extra role.

All of the above are Compute Engine resources. **Grant your account
`roles/compute.admin` on the project.** The instance resource does not
attach a service account to the VMs it creates (no `service_account` block
in the module), so `roles/iam.serviceAccountUser` is not required for a
stock deploy; only add it if you customize the topology to attach a service
account yourself.

**Enable the Compute Engine API** before the first apply:

    gcloud services enable compute.googleapis.com --project <project-id>

The export touches no other GCP API: no Cloud DNS, no IAM API calls beyond
what `compute.admin` already covers. A redirector's DNS record is something
you create at your own registrar, not a GCP resource; see
[[Deploying a Range]].

### The GCP quota that actually bites: CPUS_ALL_REGIONS

GCP caps running Compute Engine vCPUs per **project**, not per region, under
`CPUS_ALL_REGIONS` (default 32). A topology with enough hosts can exceed
this well before any single-region or machine-type limit does, which makes
it the real ceiling on how large a topology you can deploy without asking
for more. Check and raise it under **IAM & Admin > Quotas** in the console,
filtered to the Compute Engine API, before a large deploy. See [[Providers]]
for the full GCP quota table (external IPs, project/billing setup) and the
AWS equivalent (Elastic IPs, vCPUs, the Kali Marketplace subscription).

### Azure

Each range is one resource group, named by `resource_group` in
`deploy.tfvars` (default `{prefix}-{topology name}-rg`, for example
`def-goad-light-rg`). The Azure modules create the
group and everything else inside it:

- `azurerm_resource_group`
- `azurerm_virtual_network`, `azurerm_subnet`
- `azurerm_network_security_group`, `azurerm_network_security_rule`, and
  `azurerm_subnet_network_security_group_association`
- `azurerm_nat_gateway`, its `azurerm_public_ip`, and the
  `azurerm_nat_gateway_public_ip_association` and
  `azurerm_subnet_nat_gateway_association` that wire it in (one NAT gateway
  per virtual network that needs one)
- `azurerm_public_ip` (a static address for the jumpbox, and for a redirector
  on the attack side)
- `azurerm_network_interface`, `azurerm_linux_virtual_machine`,
  `azurerm_windows_virtual_machine`
- `azurerm_virtual_machine_extension` (a Custom Script Extension on Windows
  hosts, which turns on WinRM for provisioning and sets up a Windows operator)
- `azurerm_virtual_network_peering` (when a topology peers two networks)
- `azurerm_dev_test_global_vm_shutdown_schedule`, Azure's per-VM auto-stop
  schedule, when a topology sets one. It is a Microsoft.DevTestLab resource,
  not an identity one, so it needs no extra role, but that resource provider
  has to be registered (see **Azure resource providers** below).

**Simple path:** give the account or service principal you deploy as the
`Contributor` role on the subscription. It covers every resource type above,
and registering resource providers. Grant it at subscription scope: the
export creates its own resource group, so a role scoped to an existing
resource group cannot create it.

### Azure resource providers

A subscription creates a resource type only once its resource provider is
registered. The export needs two groups, and the preflight (below) treats them
differently:

- **Registered for you.** Microsoft.Compute, Microsoft.Network,
  Microsoft.Storage, and Microsoft.ManagedIdentity, plus the rest of the set
  Terraform's azurerm provider registers itself when it starts
  (Microsoft.Authorization, Microsoft.CostManagement,
  Microsoft.MarketplaceOrdering, Microsoft.Resources). This works when your
  identity may register providers, which `Contributor` can. The preflight
  only warns if one of these is not registered.
- **Yours to register.** Microsoft.DevTestLab, needed when the topology sets
  `auto_stop` (every shipped blueprint does). azurerm does not register it,
  and without it apply would fail after the VMs exist, so the preflight stops
  the deploy before anything is created.

To register them yourself, for example on an identity that may not:

    az provider register --namespace Microsoft.Compute --wait
    az provider register --namespace Microsoft.Network --wait
    az provider register --namespace Microsoft.Storage --wait
    az provider register --namespace Microsoft.ManagedIdentity --wait
    az provider register --namespace Microsoft.DevTestLab --wait

Check one:

    az provider show --namespace Microsoft.DevTestLab --query registrationState -o tsv

It prints `Registered` when it is done.

### Azure sizes and quotas

Azure subscriptions differ widely in what they may allocate, and this is the
part of an Azure deploy most likely to stop you. Azure caps vCPUs per region
twice: a total regional quota, and a quota per VM size family. It also caps
public IPs per region. A subscription can be barred from a size, or a whole
size family, in a region, which apply reports as `SkuNotAvailable`.

What we have seen on real subscriptions: a new or trial subscription often
has only 4 to 10 regional vCPUs and per-family quotas around 10, and some
subscriptions are barred from whole size families. The full `redstack` needs
16 vCPUs. At the default sizes the Azure-tested blueprints need:

| Blueprint | Hosts | vCPUs | Public IPs |
|---|---|---|---|
| `minimalc2-cli` | 4 | 8 | 3 |
| `redstack` | 8 | 16 | 3 |
| `minilab` | 3 | 6 | 2 |
| `goad-light` | 4 | 8 | 2 |
| `goad-wazuh` | 6 | 14 | 2 |

The public IPs are the jumpbox, the redirector on an offense range, and one
per NAT gateway. See your current usage and limits:

    az vm list-usage --location eastus2 -o table

Raise a quota in the Azure portal under **Quotas > Compute** (vCPUs) or
**Quotas > Networking** (public IPs), for the location you deploy into.

**VM sizes per role.** Each host takes the size of its role, the node kind.
The defaults are the AMD v5 family:

| Role | Default size |
|---|---|
| `jumpbox`, `redirector`, `teamserver`, `collector`, `operator`, `dc`, `srv` | `Standard_D2as_v5` (2 vCPUs) |
| `wks` | `Standard_B2as_v2` (2 vCPUs, burstable) |
| `siem` | `Standard_D4as_v5` (4 vCPUs) |

`deploy.tfvars` ships a commented `vm_sizes` map listing the roles in that
topology with their defaults. To change some, uncomment the first and last
lines and keep only the roles you change; a partial map overrides only the
roles it names, and the rest keep their default:

    vm_sizes = {
      jumpbox = "Standard_D2s_v5"
    }

Check whether a size is offered and unrestricted for your subscription in a
location:

    az vm list-skus --location eastus2 --size Standard_D2as_v5 -o table

### The Azure preflight

You rarely need the two commands above, because the deploy checks for you.
After `terraform init` and before `terraform apply`, `deploy.sh` runs
`azure_preflight.py`, which ships in the export. It is read only and asks your
subscription, for the location in `deploy.tfvars`:

- whether each VM size is offered there and not restricted for you (a size
  restricted only in some zones passes with a warning, since the export
  places VMs with no zone)
- whether the total regional vCPU quota has room
- whether each size family's vCPU quota has room
- whether the public IP quota has room
- whether the resource providers above are registered
- whether the resource group it would create already exists outside this
  export's Terraform state

It counts the VMs and public IPs this export's own Terraform state already
holds, so a re-run does not count the range against itself twice. It asks as
the identity apply will use: the service principal when `ARM_CLIENT_ID`,
`ARM_CLIENT_SECRET`, and `ARM_TENANT_ID` are set, otherwise your `az login`.

On a problem it stops before anything is created and says what to change: a
`vm_sizes` block that fits your quota and the sizes your subscription may use,
the quota to raise, the `az provider register` command to run, or another
`resource_group` to set. If it cannot
reach Azure (no network, no credentials, a 403) it warns and the deploy
continues; apply then reports any limit itself. Skip it entirely with:

macOS, Linux, or Git Bash:

    REDSTACKPRO_SKIP_PREFLIGHT=1 bash deploy.sh

Windows PowerShell:

    $env:REDSTACKPRO_SKIP_PREFLIGHT = '1'; .\deploy.ps1

Run it on its own at any time, from the export root:

    python azure_preflight.py .

On a pass, the deploy shows one summary line; run it on its own for the full
table.

### Windows client licensing on Azure

Windows 10 and 11 hosts on Azure boot Microsoft's client images, and a new
workstation defaults to Windows 11 (see **Windows workstations** in
[[Providers]]). Microsoft licenses Windows client VMs on Azure only for
customers with a qualifying license, for example Windows Enterprise E3 or E5
per user, a Microsoft 365 plan that includes it, or a Visual Studio
subscription for dev and test. redStackPRO does not set `license_type` on
these VMs, so license eligibility is yours to confirm; see
[Microsoft's page](https://learn.microsoft.com/azure/virtual-machines/windows/windows-desktop-multitenant-hosting-deployment).
When a topology has a Windows 10 or 11 host, the export's `DEPLOYMENT-GUIDE.md`
carries the same note. On GCP and AWS these hosts boot Windows Server 2022, so
this does not apply there.


## AWS quotas and regional planning

AWS quotas are per region, and a compile does not check them against your account.
Scope them before you deploy, so an apply does not fail partway and leave partial
infrastructure running and billing. Every item below is per region: a new region
means re-checking these.

### Elastic IPs

The AWS default is 5 Elastic IPs per region (Service Quotas code `L-0263D0A3`,
"EC2-VPC Elastic IPs"). The export allocates one for each host that takes a public
address (the jumpbox and, on the attack side, the redirector) and one for each
network that builds a NAT gateway.

| Range            | Elastic IPs | What takes them                  |
|------------------|-------------|----------------------------------|
| Defense/AD range | about 2     | jumpbox, NAT gateway             |
| Offense range    | about 3     | jumpbox, redirector, NAT gateway |

At the default of 5, a region holds only one or two concurrent ranges. Request an
increase per region in advance:

    aws service-quotas request-service-quota-increase --service-code ec2 --quota-code L-0263D0A3 --desired-value <n> --region <region>

An EIP shortfall surfaces at provisioning, after the instances are already up, so a
failed apply leaves them running. Destroy the partial range explicitly (see
**Managing a range: status, start, stop, teardown** in [[Deploying a Range]]) rather than leaving it to bill.

### vCPUs

AWS caps running On-Demand instance vCPUs per region under "Running On-Demand
Standard (A, C, D, H, I, M, R, T, Z) instances". Hosts are mostly `t3.large` and
`t3.medium` (2 vCPU each), so a large AD range (for example full GOAD plus a SIEM)
can exceed the default. Check the quota and raise it before large deploys.

### Kali Marketplace subscription

If a topology includes a Kali operator, the Kali AMI needs a one-time Marketplace
subscription on the account. A subscription covers the whole account, every
region. redStackPRO generates code and never performs account actions, so you
subscribe once yourself.

### The AWS preflight

Since 0.11.0 you rarely need to check the quotas above by hand, because the
deploy asks the account first. After `terraform init` and before
`terraform apply`, `deploy.sh` runs `aws_preflight.py`, which ships in the
export. It is read only, uses the AWS CLI you already have, and asks for the
region in `deploy.tfvars`:

- whether the Elastic IP quota has room for what this export creates, counting
  one per public host **and one per NAT gateway**, which is the count people get
  wrong
- whether the running on-demand vCPU quota has room, counted from the instance
  types this export really launches and net of what is already running in that
  region, so a second range is judged honestly
- when the topology has auto-stop, whether this identity may perform
  `iam:CreateRole`, `iam:PutRolePolicy`, `iam:PassRole` and
  `scheduler:CreateSchedule`, which `AmazonEC2FullAccess` does not grant and
  which would otherwise fail the apply at its last resource, after every host
  exists

A check that cannot run is a warning, never a stop: an unreadable Service
Quotas entry falls back to the documented default and says so, and a missing
region or CLI skips the check rather than blocking a deploy that would have
worked. Run it on its own at any time:

    python aws_preflight.py .

`REDSTACKPRO_SKIP_PREFLIGHT=1` skips it, on this provider as on the others.

### Key pair name

An EC2 key pair name is region-global (unique per region across the account). The
export names the key pair `<prefix>-key` plus a random suffix per deployment, kept in
that deployment's Terraform state (the auto-stop IAM role and schedule get the same
suffix), so two ranges in one region never collide on it, even with the same
prefix. A distinct prefix per range still keeps host names clear.

## GCP quotas and setup

A GCP deploy needs a project with billing enabled, the right API turned on, and
enough quota. A compile does not check any of this against your account.

### Project and billing

GCP resources live inside a project, and a project needs billing enabled before it
will create anything. If you do not already have one:

    gcloud projects create <project-id> --organization=<org-id>
    gcloud billing projects link <project-id> --billing-account=<billing-account-id>

Or create the project and link a billing account from the console
(console.cloud.google.com). Either way, `project` in `deploy.tfvars` is this
project's id, not its display name or number.

### Compute Engine API

The export's GCP module only creates Compute Engine resources (instances,
networks, addresses, routers, NAT), so that is the one API to enable:

    gcloud services enable compute.googleapis.com --project <project-id>

The export does not touch Cloud DNS or any other GCP API. The redirector's DNS A
record is something you create by hand at your own registrar, not a GCP resource.
See [[Deploying a Range]].

### vCPU quota

GCP caps running Compute Engine vCPUs per project under `CPUS_ALL_REGIONS`
(default 32 per project, not per region). This is the quota that actually bites: a
topology with enough hosts can exceed it well before any single-region or
machine-type limit does. Check it, and raise it if needed, under IAM & Admin >
Quotas in the console, filtered to the Compute Engine API, before a large deploy.

### External IP quota

The export reserves a static external address for the jumpbox, and for a
redirector on the attack side, so each range holds one or two per region. GCP also
caps external IP addresses per region. Check the same Quotas page, filtered to
Compute Engine "IP addresses", before running more than a couple of ranges in one
region.

**Flag:** unlike AWS's `service-quotas` CLI, a GCP quota increase is normally
requested through the console UI, not a single scriptable command. Confirm the
current process in the console before planning around a CLI-only flow.

### The GCP preflight

Since 0.11.0 the deploy asks the project first. After `terraform init` and
before `terraform apply`, `deploy.sh` runs `gcp_preflight.py`, which ships in
the export. It is read only, uses the `gcloud` CLI you already have, and asks
for the project, region and zone in `deploy.tfvars`:

- whether **`CPUS_ALL_REGIONS`** has room, which is the quota that actually
  stops a range here and which another region does not escape, counted from the
  machine types this export launches and net of what is already running
- whether the region's own `CPUS` quota has room
- whether the region's `IN_USE_ADDRESSES` quota has room for the hosts that take
  an external address; Cloud NAT needs none of its own
- whether the APIs the generated code needs are enabled, since Terraform does
  not enable them and a disabled one fails the apply partway

As on AWS, a check that cannot run is a warning rather than a stop. Run it on
its own at any time:

    python gcp_preflight.py .

## Azure quotas and setup

An Azure deploy needs a subscription, the resource providers the export uses,
and enough quota. Unlike AWS and GCP, the deploy checks the quota itself
before it applies. In short:

- **Subscription.** `subscription_id` in `deploy.tfvars`. Find it with
  `az account show --query id -o tsv`.
- **Resource providers.** Microsoft.DevTestLab has to be registered for the
  auto-stop schedule (every shipped blueprint sets one). The core set
  (Microsoft.Compute, Microsoft.Network, Microsoft.Storage,
  Microsoft.ManagedIdentity, and the rest) is registered by Terraform at apply
  when your identity may register providers.
- **vCPUs.** Azure caps vCPUs per region in total and per size family. A new
  or trial subscription often has only 4 to 10 regional vCPUs and family
  quotas around 10; the full `redstack` needs 16.
- **Size restrictions.** Some subscriptions are barred from a size or a whole
  size family in a region (`SkuNotAvailable`). Override the size per role with
  `vm_sizes` in `deploy.tfvars`.
- **Public IPs.** The tested blueprints take 2 (defense) or 3 (offense): the
  jumpbox, the NAT gateway, and on offense the redirector. Each further
  redirector or NAT gateway adds one.

The commands, the default size per role, and what the preflight checks are in
[[Cloud Prerequisites]].

## Ingress ports by node kind

Every rule that admits traffic from outside the range exists because an edge called
for it or because of `operator_source_ranges`; nothing is open to the internet by
default. Inside, an offense stack is open to itself: every host accepts all traffic
from the stack's own networks, peered ones included. A defense range stays
segmented: domain hosts and the SIEM accept all traffic from their own segment, and
everything else is edge derived. Egress is
a separate question: the cloud providers leave the security group or firewall open at
egress, and what actually leaves is decided by a segment's `egress` field and its NAT
or internet gateway routing, not by a port rule.

| Node kind | Source | Port | Protocol | Purpose |
|---|---|---|---|---|
| jumpbox | `operator_source_ranges` | 22 | tcp | operator ssh access |
| jumpbox | `operator_source_ranges` | 443 | tcp | the Guacamole portal, `access_mode: public` (default) only |
| jumpbox | `operator_source_ranges` | the `vpn_port` overlay (default 51820 WireGuard, 1194 OpenVPN) | the `vpn_protocol` overlay (udp or tcp) | operator VPN access, `access_mode: wireguard` or `openvpn` only; the portal then sits behind this tunnel instead of on 443 |
| jumpbox | its own segment | all | all | the foothold rule: accepts traffic range hosts initiate back to it, such as a coerced or relayed NTLM callback, or a pivot return |
| redirector | `0.0.0.0/0` | the `fronts` edge's `listen_port` (443 in every shipped example) | tcp, or udp when the edge's protocol is `dns` | the fronted C2 traffic |
| redirector | `0.0.0.0/0` | 80 | tcp | the Certbot ACME http-01 challenge, and the http to https redirect |
| teamserver | the redirector on a `fronts` edge | the edge's `upstream_port` (443 in every shipped example) | tcp, or udp when the edge's protocol is `dns` | fronted C2 traffic forwarded by the redirector |
| teamserver | the operator(s) that drive it | Mythic 7443, Sliver 31337, Adaptix 4321 | tcp | the C2's own operator control plane (a `none` teamserver opens none; see the note below) |
| collector | senders on a `logs_to` edge | the collector's `ingest_port` overlay, default 5044 | tcp | log shipping ingest, Logstash's beats input by default |

The jumpbox also reaches every host it manages, on 22 (ssh) or 5986 (WinRM), plus
3389 when the Guacamole portal needs an RDP tile (a Windows host, or a desktop mode
Kali operator). Those rules sit on the managed host's own firewall entry, not the
jumpbox's, so they are not in the table above.

**The `none` teamserver.** A `none` teamserver stands up no service. It is a plain
Debian box for a custom, operator-supplied C2 (OC2, Cobalt Strike, or any C2 you
bring), so redStackPRO opens no control port for it.

"""Ask the AWS account, read only, whether this export's apply can succeed.

Azure had this first and the reason generalises: a no that arrives mid apply is
the expensive kind. Terraform creates what it can and then stops, so the range
is half built, a NAT gateway is already billing, and the operator has to work
out what to delete before trying again. That happened on a live range: the
Elastic IP limit was reached on the fourth of nine hosts, and the teardown had
to clean up thirty seven resources that should never have been made.

What it checks, which is what a range actually runs out of:

  Elastic IPs   the limit a range meets first, and the easiest to miscount,
                because every NAT gateway holds one as well as every public
                host. A two network offense range spends five of the default
                five on its own.
  vCPUs         the running on demand standard instance limit, counted from
                the instance types this export really launches.
  auto-stop     the schedule is an EventBridge Scheduler schedule and an IAM
                role. AmazonEC2FullAccess does not cover either, so an
                otherwise fine deploy fails at the last resource.

Stdlib only, and it shells out to the AWS CLI rather than importing boto3,
because the CLI is already a documented prerequisite and the export must stay
dependency free. Read only throughout: every call is a describe, a get or a
simulate.

Run it on its own at any time:

    python aws_preflight.py .
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SKIP_ENV = "REDSTACKPRO_SKIP_PREFLIGHT"

# Service Quotas codes. EC2-VPC Elastic IPs, and running on-demand Standard
# (A, C, D, H, I, M, R, T, Z) instances, which is every type this product uses.
EIP_QUOTA = ("ec2", "L-0263D0A3")
VCPU_QUOTA = ("ec2", "L-1216C47A")

# Fallbacks for when Service Quotas is not reachable or not permitted. These are
# the documented AWS defaults; a warning says the number is assumed.
DEFAULT_EIP_LIMIT = 5
DEFAULT_VCPU_LIMIT = 32

# The actions the auto-stop schedule needs beyond EC2.
AUTOSTOP_ACTIONS = [
    "iam:CreateRole", "iam:PutRolePolicy", "iam:PassRole",
    "scheduler:CreateSchedule",
]


class CliError(Exception):
    pass


def run_aws(args, region, run=subprocess.run, timeout=60):
    """One AWS CLI call, JSON out. Raises CliError with the CLI's own words."""
    # shutil.which, not the bare name: on Windows aws is a .cmd and
    # subprocess will not resolve it, which skipped the check silently.
    exe = shutil.which("aws")
    if not exe:
        raise CliError("the aws CLI is not on PATH")
    cmd = [exe] + args + ["--region", region, "--output", "json"]
    try:
        proc = run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise CliError("the AWS CLI is not on PATH")
    except subprocess.TimeoutExpired:
        raise CliError("the AWS CLI did not answer in %ds" % timeout)
    if proc.returncode != 0:
        raise CliError((proc.stderr or proc.stdout or "").strip().splitlines()[-1]
                       if (proc.stderr or proc.stdout).strip() else "call failed")
    if not proc.stdout.strip():
        return {}
    return json.loads(proc.stdout)


def read_region(root, env):
    """deploy.tfvars wins, then the usual AWS environment, then the manifest."""
    tfvars = root / "deploy.tfvars"
    if tfvars.is_file():
        for line in tfvars.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line.startswith("region") and "=" in line:
                value = line.split("=", 1)[1].strip().strip('"')
                if value:
                    return value
    return env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION") or ""


def quota(code, region, fallback, run=subprocess.run):
    """A Service Quotas limit, or the documented default with a note."""
    service, quota_code = code
    try:
        got = run_aws(["service-quotas", "get-service-quota",
                       "--service-code", service, "--quota-code", quota_code],
                      region, run=run)
        value = got.get("Quota", {}).get("Value")
        if value:
            return int(value), None
    except CliError as exc:
        return fallback, str(exc)
    return fallback, "Service Quotas returned no value"


def vcpus_for(types, region, run=subprocess.run):
    """{instance type: vCPUs}, asked of the account's own region."""
    if not types:
        return {}
    got = run_aws(["ec2", "describe-instance-types",
                   "--instance-types"] + sorted(types), region, run=run)
    return {t["InstanceType"]: t["VCpuInfo"]["DefaultVCpus"]
            for t in got.get("InstanceTypes", [])}


def in_use(region, run=subprocess.run):
    """Elastic IPs held and vCPUs running, so need is counted net of them."""
    addrs = run_aws(["ec2", "describe-addresses"], region, run=run)
    eips = len(addrs.get("Addresses", []))
    inst = run_aws(["ec2", "describe-instances", "--filters",
                    "Name=instance-state-name,Values=pending,running"],
                   region, run=run)
    running = []
    for res in inst.get("Reservations", []):
        for i in res.get("Instances", []):
            running.append(i["InstanceType"])
    return eips, running


def can_autostop(region, run=subprocess.run):
    """Simulate the auto-stop actions against the caller's own policies."""
    who = run_aws(["sts", "get-caller-identity"], region, run=run)
    arn = who.get("Arn", "")
    if ":assumed-role/" in arn:
        # simulate wants the role, not the session
        part = arn.split(":assumed-role/", 1)[1].split("/")[0]
        arn = "arn:aws:iam::%s:role/%s" % (who.get("Account", ""), part)
    got = run_aws(["iam", "simulate-principal-policy",
                   "--policy-source-arn", arn,
                   "--action-names"] + AUTOSTOP_ACTIONS, region, run=run)
    denied = [r["EvalActionName"] for r in got.get("EvaluationResults", [])
              if r.get("EvalDecision") != "allowed"]
    return denied, arn


def assess(manifest, facts):
    """Pure: facts in, (lines, fails, warns, summary) out. A fail is a list of
    lines, the first saying what is wrong."""
    lines, fails, warns = [], [], []
    hosts = manifest.get("hosts", [])
    public = sum(1 for h in hosts if h.get("public_ip"))
    nat = int(manifest.get("nat_ips", 0))
    need_eip = public + nat

    per_type = facts["vcpus_by_type"]
    need_vcpu = sum(per_type.get(h.get("instance_type"), 0) for h in hosts)
    unknown = sorted({h.get("instance_type") for h in hosts
                      if h.get("instance_type") not in per_type})
    if unknown:
        warns.append("could not read vCPUs for %s, so the vCPU total is low by "
                     "whatever they use." % ", ".join(unknown))

    used_vcpu = sum(per_type.get(t, 0) for t in facts["running_types"])
    rows = [
        {"label": "Elastic IPs", "need": need_eip, "used": facts["eips_used"],
         "limit": facts["eip_limit"]},
        {"label": "Running on-demand vCPUs", "need": need_vcpu,
         "used": used_vcpu, "limit": facts["vcpu_limit"]},
    ]

    lines.append("   %-26s %5s %6s %6s  %s"
                 % ("quota", "need", "used", "limit", "status"))
    for r in rows:
        r["gap"] = r["need"] + r["used"] - r["limit"]
        lines.append("   %-26s %5d %6d %6d  %s" % (
            r["label"], r["need"], r["used"], r["limit"],
            "ok" if r["gap"] <= 0 else "SHORT by %d" % r["gap"]))
    lines.append("")
    lines.append("   %d host(s), %d with a public address, %d NAT gateway(s)"
                 % (len(hosts), public, nat))
    lines.append("")

    for r in rows:
        if r["gap"] <= 0:
            continue
        if r["label"].startswith("Elastic"):
            fails.append([
                "Elastic IP limit reached: this apply needs %d, %d of %d are in "
                "use (short by %d)." % (r["need"], r["used"], r["limit"], r["gap"]),
                "Every NAT gateway holds one as well as every public host.",
                "Release unused addresses (aws ec2 describe-addresses), request a "
                "quota increase (Service Quotas, EC2, EC2-VPC Elastic IPs), or "
                "deploy into a region with room.",
            ])
        else:
            fails.append([
                "vCPU limit reached: this apply needs %d, %d of %d are in use "
                "(short by %d)." % (r["need"], r["used"], r["limit"], r["gap"]),
                "Request a quota increase (Service Quotas, EC2, Running On-Demand "
                "Standard instances), stop another range, or use a region with room.",
            ])

    denied = facts.get("autostop_denied")
    if manifest.get("auto_stop") and denied:
        fails.append([
            "The auto-stop schedule needs permissions this identity does not "
            "have: %s." % ", ".join(denied),
            "AmazonEC2FullAccess does not cover them, and apply would fail at "
            "the last resource, after every host exists.",
            "Grant those actions, or turn auto-stop off in the canvas: Inspector, "
            "click empty space, Topology settings, Auto-stop, then export again.",
        ])
    if facts.get("autostop_note"):
        warns.append(facts["autostop_note"])
    for note in facts.get("quota_notes", []):
        warns.append(note)

    tight = max(rows, key=lambda r: r["need"] + r["used"] - r["limit"])
    summary = "%d host(s)" % len(hosts)
    if tight["limit"]:
        summary += ", %s %d of %d" % (tight["label"].lower(),
                                      tight["used"] + tight["need"],
                                      tight["limit"])
    return lines, fails, warns, summary


def gather(root, region, run=subprocess.run):
    """Every read-only call, with a warning rather than a stop when one fails."""
    manifest = json.loads((root / "terraform" / "preflight.json")
                          .read_text(encoding="utf-8"))
    notes = []
    eip_limit, note = quota(EIP_QUOTA, region, DEFAULT_EIP_LIMIT, run=run)
    if note:
        notes.append("could not read the Elastic IP quota (%s); assuming the "
                     "default of %d." % (note, DEFAULT_EIP_LIMIT))
    vcpu_limit, note = quota(VCPU_QUOTA, region, DEFAULT_VCPU_LIMIT, run=run)
    if note:
        notes.append("could not read the vCPU quota (%s); assuming the default "
                     "of %d." % (note, DEFAULT_VCPU_LIMIT))

    eips_used, running_types = in_use(region, run=run)
    wanted = {h.get("instance_type") for h in manifest.get("hosts", [])}
    wanted |= set(running_types)
    vcpus_by_type = vcpus_for({t for t in wanted if t}, region, run=run)

    denied, note = [], None
    if manifest.get("auto_stop"):
        try:
            denied, _arn = can_autostop(region, run=run)
        except CliError as exc:
            note = ("could not check the auto-stop permissions (%s), so apply "
                    "may still stop at the schedule." % exc)
    return manifest, {
        "eip_limit": eip_limit, "vcpu_limit": vcpu_limit,
        "eips_used": eips_used, "running_types": running_types,
        "vcpus_by_type": vcpus_by_type,
        "autostop_denied": denied, "autostop_note": note,
        "quota_notes": notes,
    }


def main(argv=None, env=None, run=subprocess.run, out=print):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("export", nargs="?", default=".")
    ap.add_argument("--brief", action="store_true",
                    help="on a pass, print only warnings and one summary: line")
    args = ap.parse_args(argv)
    env = os.environ if env is None else env
    root = Path(args.export)

    if env.get(SKIP_ENV, "0") == "1":
        out("summary: skipped (%s=1)" % SKIP_ENV if args.brief
            else "aws preflight skipped (%s=1)." % SKIP_ENV)
        return 0

    region = read_region(root, env)
    if not region:
        out("WARNING: no region in deploy.tfvars, so the preflight was skipped.")
        out("summary: not checked (see the warning)" if args.brief else "")
        return 0

    try:
        manifest, facts = gather(root, region, run=run)
    except (CliError, OSError, ValueError) as exc:
        out("WARNING: could not ask AWS (%s), so the preflight was skipped." % exc)
        out("summary: not checked (see the warning)" if args.brief else "")
        return 0

    lines, fails, warns, summary = assess(manifest, facts)
    if not args.brief or fails:
        out("   aws preflight: region %s" % region)
        for line in lines:
            out(line)
    for w in warns:
        out("WARNING: %s" % w)

    if not fails:
        if args.brief:
            out("summary: %s" % summary)
        else:
            out("")
            out("aws preflight passed.")
        return 0

    for fail in fails:
        out("")
        out("FAIL: %s" % fail[0])
        for line in fail[1:]:
            out("      %s" % line)
    out("")
    out("aws preflight failed, so apply was not started and nothing was created.")
    out("  To deploy anyway, run:")
    if env.get("REDSTACKPRO_FROM_PS1") == "1":
        out("    $env:%s = '1'; .\\deploy.ps1" % SKIP_ENV)
    else:
        out("    %s=1 bash deploy.sh" % SKIP_ENV)
    return 1


if __name__ == "__main__":
    sys.exit(main())

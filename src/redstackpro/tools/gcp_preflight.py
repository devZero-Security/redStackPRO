"""Ask the GCP project, read only, whether this export's apply can succeed.

The same reason Azure and AWS have one: a no that arrives mid apply leaves a
half built range behind, and on GCP the limit that stops a range is not the one
people look at. The regional CPU quota is usually generous; the gate is the
GLOBAL CPUS_ALL_REGIONS quota, which defaults to 32 per project and applies
wherever the range is deployed, so moving region does not help.

What it checks:

  CPUS_ALL_REGIONS   the global CPU limit, the real gate, counted from the
                     machine types this export launches
  regional CPUS      the per region limit for the region being deployed to
  IN_USE_ADDRESSES   external addresses, one per host that takes one; Cloud NAT
                     needs none of its own
  services           the APIs the HCL needs, because terraform does not enable
                     them and apply fails partway when one is off

Stdlib only, shelling out to the gcloud CLI, which is already a documented
prerequisite. Read only: every call is a describe or a list.

    python gcp_preflight.py .
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SKIP_ENV = "REDSTACKPRO_SKIP_PREFLIGHT"

# compute is the one apply cannot start without; the others fail it partway.
REQUIRED_SERVICES = {
    "compute.googleapis.com": "every instance, network and firewall rule",
    "oslogin.googleapis.com": "the platform account's ssh access",
}

DEFAULT_GLOBAL_CPUS = 32


class CliError(Exception):
    pass


def run_gcloud(args, run=subprocess.run, timeout=90):
    # shutil.which, not the bare name: on Windows gcloud is a .cmd and
    # subprocess will not resolve it, which skipped the check silently.
    exe = shutil.which("gcloud")
    if not exe:
        raise CliError("the gcloud CLI is not on PATH")
    cmd = [exe] + args + ["--format", "json"]
    try:
        proc = run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise CliError("the gcloud CLI is not on PATH")
    except subprocess.TimeoutExpired:
        raise CliError("gcloud did not answer in %ds" % timeout)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise CliError(tail[-1] if tail else "call failed")
    if not proc.stdout.strip():
        return {}
    return json.loads(proc.stdout)


def read_tfvar(root, name):
    tfvars = root / "deploy.tfvars"
    if not tfvars.is_file():
        return ""
    for line in tfvars.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith(name) and "=" in line:
            return line.split("=", 1)[1].strip().strip('"')
    return ""


def quotas_from(entries):
    """{metric: (usage, limit)} from a project-info or region describe."""
    out = {}
    for q in entries or []:
        try:
            out[q["metric"]] = (float(q.get("usage", 0)), float(q["limit"]))
        except (KeyError, TypeError, ValueError):
            continue
    return out


def machine_vcpus(types, zone, run=subprocess.run):
    """{machine type: guestCpus}, asked of the zone the deploy uses."""
    out = {}
    for mt in sorted({t for t in types if t}):
        try:
            got = run_gcloud(["compute", "machine-types", "describe", mt,
                              "--zone", zone], run=run)
            if isinstance(got, dict) and got.get("guestCpus"):
                out[mt] = int(got["guestCpus"])
        except CliError:
            continue
    return out


def assess(manifest, facts):
    """Pure: facts in, (lines, fails, warns, summary) out."""
    lines, fails, warns = [], [], []
    hosts = manifest.get("hosts", [])
    per_type = facts["vcpus_by_type"]
    need_cpus = sum(per_type.get(h.get("machine_type"), 0) for h in hosts)
    unknown = sorted({h.get("machine_type") for h in hosts
                      if h.get("machine_type") not in per_type})
    if unknown:
        warns.append("could not read vCPUs for %s, so the CPU total is low by "
                     "whatever they use." % ", ".join(unknown))
    need_ips = int(manifest.get("external_ips", 0))

    rows = []
    g_use, g_limit = facts["global_cpus"]
    rows.append({"label": "CPUS_ALL_REGIONS (global)", "need": need_cpus,
                 "used": g_use, "limit": g_limit, "key": "global"})
    if facts.get("region_cpus"):
        r_use, r_limit = facts["region_cpus"]
        rows.append({"label": "CPUS (%s)" % facts["region"], "need": need_cpus,
                     "used": r_use, "limit": r_limit, "key": "regional"})
    if facts.get("region_ips"):
        i_use, i_limit = facts["region_ips"]
        rows.append({"label": "IN_USE_ADDRESSES (%s)" % facts["region"],
                     "need": need_ips, "used": i_use, "limit": i_limit,
                     "key": "addresses"})

    lines.append("   %-30s %5s %6s %6s  %s"
                 % ("quota", "need", "used", "limit", "status"))
    for r in rows:
        r["gap"] = r["need"] + r["used"] - r["limit"]
        lines.append("   %-30s %5d %6d %6d  %s" % (
            r["label"], r["need"], r["used"], r["limit"],
            "ok" if r["gap"] <= 0 else "SHORT by %d" % int(r["gap"])))
    lines.append("")
    lines.append("   %d host(s), %d with an external address, %d network(s)"
                 % (len(hosts), need_ips, manifest.get("networks", 0)))
    lines.append("")

    for r in rows:
        if r["gap"] <= 0:
            continue
        if r["key"] == "global":
            fails.append([
                "The global CPU quota is short: this apply needs %d, %d of %d "
                "are in use (short by %d)."
                % (r["need"], r["used"], r["limit"], r["gap"]),
                "CPUS_ALL_REGIONS applies across every region, so deploying "
                "somewhere else does not help.",
                "Raise it at IAM and admin, Quotas, filter CPUS_ALL_REGIONS, or "
                "delete instances in any region.",
            ])
        elif r["key"] == "regional":
            fails.append([
                "The CPU quota in %s is short: this apply needs %d, %d of %d are "
                "in use (short by %d)."
                % (facts["region"], r["need"], r["used"], r["limit"], r["gap"]),
                "Raise the regional CPUS quota, or deploy to another region.",
            ])
        else:
            fails.append([
                "The external address quota in %s is short: this export creates "
                "%d, %d of %d are in use (short by %d)."
                % (facts["region"], r["need"], r["used"], r["limit"], r["gap"]),
                "Release unused static addresses, or raise IN_USE_ADDRESSES.",
            ])

    off = facts.get("services_off") or {}
    if off:
        fails.append(
            ["%s is not enabled on this project, and terraform does not enable "
             "it, so apply would fail partway." % name
             for name in sorted(off)][:1]
            + ["It is needed for %s." % off[sorted(off)[0]],
               "To enable, run:",
               "  gcloud services enable %s --project %s"
               % (" ".join(sorted(off)), facts.get("project", "PROJECT"))])
    if facts.get("services_note"):
        warns.append(facts["services_note"])
    for note in facts.get("quota_notes", []):
        warns.append(note)

    summary = "%d host(s), %d vCPU, global CPUs %d of %d" % (
        len(hosts), need_cpus, int(g_use + need_cpus), int(g_limit))
    return lines, fails, warns, summary


def gather(root, project, region, zone, run=subprocess.run):
    manifest = json.loads((root / "terraform" / "preflight.json")
                          .read_text(encoding="utf-8"))
    notes = []
    info = run_gcloud(["compute", "project-info", "describe",
                       "--project", project], run=run)
    g = quotas_from(info.get("quotas"))
    global_cpus = g.get("CPUS_ALL_REGIONS", (0.0, float(DEFAULT_GLOBAL_CPUS)))
    if "CPUS_ALL_REGIONS" not in g:
        notes.append("could not read CPUS_ALL_REGIONS; assuming the default "
                     "of %d." % DEFAULT_GLOBAL_CPUS)

    region_cpus = region_ips = None
    try:
        rinfo = run_gcloud(["compute", "regions", "describe", region,
                            "--project", project], run=run)
        rq = quotas_from(rinfo.get("quotas"))
        region_cpus = rq.get("CPUS")
        region_ips = rq.get("IN_USE_ADDRESSES")
    except CliError as exc:
        notes.append("could not read the %s quotas (%s)." % (region, exc))

    services_off, services_note = {}, None
    try:
        enabled = run_gcloud(["services", "list", "--enabled",
                              "--project", project], run=run)
        names = {s.get("config", {}).get("name") or s.get("name", "")
                 for s in enabled} if isinstance(enabled, list) else set()
        names = {n.split("/")[-1] for n in names if n}
        services_off = {k: v for k, v in REQUIRED_SERVICES.items()
                        if names and k not in names}
    except CliError as exc:
        services_note = ("could not list enabled services (%s), so apply may "
                         "still stop on a disabled API." % exc)

    types = {h.get("machine_type") for h in manifest.get("hosts", [])}
    return manifest, {
        "project": project, "region": region,
        "global_cpus": global_cpus, "region_cpus": region_cpus,
        "region_ips": region_ips,
        "vcpus_by_type": machine_vcpus(types, zone, run=run),
        "services_off": services_off, "services_note": services_note,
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
            else "gcp preflight skipped (%s=1)." % SKIP_ENV)
        return 0

    project = read_tfvar(root, "project")
    region = read_tfvar(root, "region")
    zone = read_tfvar(root, "zone") or (region + "-a" if region else "")
    if not project or not region:
        out("WARNING: no project or region in deploy.tfvars, so the preflight "
            "was skipped.")
        out("summary: not checked (see the warning)" if args.brief else "")
        return 0

    try:
        manifest, facts = gather(root, project, region, zone, run=run)
    except (CliError, OSError, ValueError) as exc:
        out("WARNING: could not ask GCP (%s), so the preflight was skipped." % exc)
        out("summary: not checked (see the warning)" if args.brief else "")
        return 0

    lines, fails, warns, summary = assess(manifest, facts)
    if not args.brief or fails:
        out("   gcp preflight: project %s, region %s" % (project, region))
        for line in lines:
            out(line)
    for w in warns:
        out("WARNING: %s" % w)

    if not fails:
        if args.brief:
            out("summary: %s" % summary)
        else:
            out("")
            out("gcp preflight passed.")
        return 0

    for fail in fails:
        out("")
        out("FAIL: %s" % fail[0])
        for line in fail[1:]:
            out("      %s" % line)
    out("")
    out("gcp preflight failed, so apply was not started and nothing was created.")
    out("  To deploy anyway, run:")
    if env.get("REDSTACKPRO_FROM_PS1") == "1":
        out("    $env:%s = '1'; .\\deploy.ps1" % SKIP_ENV)
    else:
        out("    %s=1 bash deploy.sh" % SKIP_ENV)
    return 1


if __name__ == "__main__":
    sys.exit(main())

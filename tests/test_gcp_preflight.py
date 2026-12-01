"""The GCP preflight.

The gate on GCP is the GLOBAL CPUS_ALL_REGIONS quota, not the regional one, so
the test that matters most is that a global shortfall fails and says moving
region will not help.
"""

import json

import pytest

from redstackpro.registry import Registry
from redstackpro.terraform import generate
from redstackpro.tools import gcp_preflight as gp
from shipped import example


def manifest(hosts=4, external=2, networks=2, machine="e2-standard-2"):
    return {
        "provider": "gcp",
        "default_region": "us-east4",
        "hosts": [{"name": "h%d" % i, "role": "teamserver",
                   "public_ip": i < external, "machine_type": machine}
                  for i in range(hosts)],
        "networks": networks,
        "external_ips": external,
    }


def facts(global_cpus=(0, 32), region_cpus=(0, 200), region_ips=(0, 8),
          vcpus=None, services_off=None, services_note=None,
          quota_notes=(), region="us-east4", project="p"):
    return {
        "project": project, "region": region,
        "global_cpus": global_cpus, "region_cpus": region_cpus,
        "region_ips": region_ips,
        "vcpus_by_type": vcpus if vcpus is not None else {
            "e2-standard-2": 2, "e2-standard-4": 4, "e2-medium": 2},
        "services_off": services_off or {}, "services_note": services_note,
        "quota_notes": list(quota_notes),
    }


def test_a_range_that_fits_passes():
    _l, fails, _w, summary = gp.assess(manifest(), facts())
    assert fails == []
    assert "global CPUs" in summary


def test_the_global_cpu_quota_is_the_one_that_stops_a_range():
    """CPUS_ALL_REGIONS defaults to 32 per project, and no region escapes it."""
    m = manifest(hosts=10, machine="e2-standard-4")  # 40 vCPU
    _l, fails, _w, _s = gp.assess(m, facts(global_cpus=(0, 32),
                                           region_cpus=(0, 200)))
    assert fails, "40 vCPU against a global 32 must fail"
    assert "global CPU quota is short" in fails[0][0]
    assert any("does not help" in line for line in fails[0])


def test_the_global_failure_names_where_to_raise_it():
    m = manifest(hosts=10, machine="e2-standard-4")
    _l, fails, _w, _s = gp.assess(m, facts(global_cpus=(0, 32)))
    assert any("CPUS_ALL_REGIONS" in line for line in fails[0])


def test_cpus_already_running_count_against_the_global_limit():
    """A second range is the case that bites."""
    m = manifest(hosts=4, machine="e2-standard-4")  # 16 vCPU
    assert gp.assess(m, facts(global_cpus=(0, 32)))[1] == []
    short = gp.assess(m, facts(global_cpus=(20, 32)))[1]
    assert any("global CPU quota is short" in f[0] for f in short)


def test_a_regional_shortfall_suggests_another_region():
    m = manifest(hosts=4, machine="e2-standard-4")
    _l, fails, _w, _s = gp.assess(
        m, facts(global_cpus=(0, 500), region_cpus=(0, 8)))
    assert any("CPU quota in us-east4 is short" in f[0] for f in fails)
    body = " ".join(next(f for f in fails if "us-east4" in f[0]))
    assert "another region" in body


def test_external_addresses_are_counted():
    m = manifest(hosts=6, external=6)
    _l, fails, _w, _s = gp.assess(m, facts(region_ips=(2, 4)))
    assert any("external address quota" in f[0] for f in fails)


def test_a_disabled_api_fails_before_apply():
    off = {"compute.googleapis.com": "every instance, network and firewall rule"}
    _l, fails, _w, _s = gp.assess(manifest(), facts(services_off=off))
    assert fails
    body = " ".join(fails[0])
    assert "not enabled" in body
    assert "gcloud services enable compute.googleapis.com" in body


def test_an_unreadable_quota_is_a_warning_not_a_stop():
    _l, fails, warns, _s = gp.assess(
        manifest(), facts(quota_notes=["could not read CPUS_ALL_REGIONS"]))
    assert fails == []
    assert any("could not read" in w for w in warns)


def test_an_unknown_machine_type_warns_rather_than_undercounting():
    m = manifest(machine="e2-enormous-99")
    _l, _f, warns, _s = gp.assess(m, facts(vcpus={"e2-standard-2": 2}))
    assert any("e2-enormous-99" in w for w in warns)


# -- the manifest the tool reads is the one the backend writes

def test_the_backend_writes_what_the_preflight_expects():
    files = generate(example("redstack.json"), provider="gcp")
    body = json.loads(files["terraform/preflight.json"])
    assert body["provider"] == "gcp"
    for host in body["hosts"]:
        assert set(host) == {"name", "role", "public_ip", "machine_type"}
    assert isinstance(body["networks"], int)
    assert isinstance(body["external_ips"], int)
    gp.assess(body, facts())


def test_every_gcp_export_ships_the_preflight():
    from redstackpro.export import compile_topology
    files = compile_topology(example("redstack.json"), Registry(), provider="gcp")
    assert "gcp_preflight.py" in files


def test_an_aws_export_does_not_ship_the_gcp_preflight():
    from redstackpro.export import compile_topology
    files = compile_topology(example("redstack.json"), Registry(), provider="aws")
    assert "gcp_preflight.py" not in files


def test_the_cli_is_resolved_rather_than_assumed(monkeypatch):
    """On Windows gcloud is a .cmd, which subprocess will not find by name, and
    the check skipped itself silently until it resolved the path first."""
    monkeypatch.setattr(gp.shutil, "which", lambda name: None)
    with pytest.raises(gp.CliError) as excinfo:
        gp.run_gcloud(["version"])
    assert "not on PATH" in str(excinfo.value)


def test_no_project_is_a_warning_not_a_stop(tmp_path):
    out = []
    rc = gp.main([str(tmp_path)], env={}, out=out.append)
    assert rc == 0
    assert any("no project or region" in line for line in out)


def test_the_skip_switch_is_honoured(tmp_path):
    out = []
    rc = gp.main([str(tmp_path)], env={"REDSTACKPRO_SKIP_PREFLIGHT": "1"},
                 out=out.append)
    assert rc == 0
    assert any("skipped" in line for line in out)

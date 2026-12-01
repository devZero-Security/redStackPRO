"""The AWS preflight: what it stops, what it lets through, and what it says.

The point of the tool is that a no arrives BEFORE apply. A live account with
room cannot prove that, so the failures here are driven by injected facts, and
the shape of those facts is pinned by a test that runs the real assembly over a
real export.
"""

import json

import pytest

from redstackpro.registry import Registry
from redstackpro.terraform import generate
from redstackpro.tools import aws_preflight as ap
from shipped import example


def manifest(hosts=2, public=2, nat=1, auto_stop=False, kind="t3.medium"):
    return {
        "provider": "aws",
        "default_region": "us-east-1",
        "hosts": [{"name": "h%d" % i, "role": "jumpbox",
                   "public_ip": i < public, "instance_type": kind}
                  for i in range(hosts)],
        "nat_ips": nat,
        "auto_stop": auto_stop,
    }


def facts(eip_limit=5, eips_used=0, vcpu_limit=32, running=(),
          vcpus=None, denied=(), note=None, quota_notes=()):
    return {
        "eip_limit": eip_limit, "vcpu_limit": vcpu_limit,
        "eips_used": eips_used, "running_types": list(running),
        "vcpus_by_type": vcpus if vcpus is not None else {"t3.medium": 2,
                                                          "t3.large": 2},
        "autostop_denied": list(denied), "autostop_note": note,
        "quota_notes": list(quota_notes),
    }


def test_a_range_that_fits_passes():
    lines, fails, warns, summary = ap.assess(manifest(), facts())
    assert fails == []
    assert "host(s)" in summary


def test_the_nat_gateway_address_counts_toward_the_limit():
    """The live failure: a NAT gateway holds an Elastic IP too, so counting
    only the public hosts says there is room when there is not."""
    # 3 public hosts + 2 NAT = 5, which is the default limit, so one more fails
    m = manifest(hosts=3, public=3, nat=2)
    _l, fails, _w, _s = ap.assess(m, facts(eip_limit=5, eips_used=1))
    assert fails, "5 needed plus 1 in use against a limit of 5 must fail"
    assert "Elastic IP limit reached" in fails[0][0]
    assert any("NAT gateway holds one" in line for line in fails[0])


def test_an_elastic_ip_failure_says_how_to_clear_it():
    _l, fails, _w, _s = ap.assess(manifest(hosts=4, public=4, nat=2),
                                  facts(eip_limit=5))
    body = " ".join(fails[0])
    assert "describe-addresses" in body
    assert "quota increase" in body


def test_vcpu_shortfall_fails_before_apply():
    m = manifest(hosts=8, public=1, nat=0, kind="t3.large")
    _l, fails, _w, _s = ap.assess(m, facts(vcpu_limit=8))
    assert any("vCPU limit reached" in f[0] for f in fails)


def test_vcpus_already_running_count_against_the_limit():
    """A second range is the case that bites, so used has to be real usage."""
    m = manifest(hosts=4, public=1, nat=0)
    ok = ap.assess(m, facts(vcpu_limit=16, running=()))[1]
    assert ok == []
    short = ap.assess(m, facts(vcpu_limit=16,
                               running=["t3.large"] * 5))[1]
    assert any("vCPU" in f[0] for f in short)


def test_autostop_permissions_are_checked_only_when_auto_stop_is_on():
    denied = ["iam:CreateRole", "scheduler:CreateSchedule"]
    off = ap.assess(manifest(auto_stop=False), facts(denied=denied))[1]
    assert off == []
    on = ap.assess(manifest(auto_stop=True), facts(denied=denied))[1]
    assert any("auto-stop schedule needs permissions" in f[0] for f in on)


def test_the_autostop_failure_names_the_actions_and_the_way_out():
    on = ap.assess(manifest(auto_stop=True),
                   facts(denied=["iam:PassRole"]))[1]
    body = " ".join(next(f for f in on if "auto-stop" in f[0]))
    assert "iam:PassRole" in body
    assert "AmazonEC2FullAccess" in body
    # the canvas route out, since turning it off is a topology change
    assert "Auto-stop" in body


def test_an_unreadable_quota_is_a_warning_not_a_stop():
    _l, fails, warns, _s = ap.assess(
        manifest(), facts(quota_notes=["could not read the vCPU quota"]))
    assert fails == []
    assert any("could not read" in w for w in warns)


def test_an_unknown_instance_type_warns_rather_than_undercounting_silently():
    m = manifest(kind="t9.enormous")
    _l, _f, warns, _s = ap.assess(m, facts(vcpus={"t3.medium": 2}))
    assert any("t9.enormous" in w for w in warns)


# -- the manifest the tool reads is the one the backend writes

def test_the_backend_writes_what_the_preflight_expects():
    files = generate(example("redstack.json"), provider="aws")
    body = json.loads(files["terraform/preflight.json"])
    assert body["provider"] == "aws"
    assert body["hosts"] and body["default_region"]
    for host in body["hosts"]:
        assert set(host) == {"name", "role", "public_ip", "instance_type"}
    assert isinstance(body["nat_ips"], int)
    assert isinstance(body["auto_stop"], bool)
    # and it assesses without raising, which is the contract that matters
    ap.assess(body, facts())


def test_every_aws_export_ships_the_preflight():
    from redstackpro.export import compile_topology
    files = compile_topology(example("redstack.json"), Registry(), provider="aws")
    assert "aws_preflight.py" in files
    assert "preflight.json" in " ".join(files)


def test_a_gcp_export_does_not_ship_the_aws_preflight():
    from redstackpro.export import compile_topology
    files = compile_topology(example("redstack.json"), Registry(), provider="gcp")
    assert "aws_preflight.py" not in files


@pytest.mark.parametrize("from_ps1,command", [
    ({}, "    REDSTACKPRO_SKIP_PREFLIGHT=1 bash deploy.sh"),
    ({"REDSTACKPRO_FROM_PS1": "1"},
     "    $env:REDSTACKPRO_SKIP_PREFLIGHT = '1'; .\\deploy.ps1"),
])
def test_a_failure_names_the_override_for_the_shell_it_came_from(
        tmp_path, from_ps1, command, monkeypatch):
    (tmp_path / "terraform").mkdir()
    (tmp_path / "terraform" / "preflight.json").write_text(
        json.dumps(manifest(hosts=6, public=6, nat=2)), encoding="utf-8")
    (tmp_path / "deploy.tfvars").write_text('region = "us-east-1"\n',
                                            encoding="utf-8")
    monkeypatch.setattr(ap, "gather", lambda root, region, run=None: (
        json.loads((tmp_path / "terraform" / "preflight.json")
                   .read_text(encoding="utf-8")), facts(eip_limit=5)))
    out = []
    rc = ap.main([str(tmp_path)], env=dict(from_ps1), out=out.append)
    assert rc == 1
    assert out[-1] == command


def test_the_skip_switch_is_honoured(tmp_path):
    out = []
    rc = ap.main([str(tmp_path)], env={"REDSTACKPRO_SKIP_PREFLIGHT": "1"},
                 out=out.append)
    assert rc == 0
    assert any("skipped" in line for line in out)


def test_no_region_is_a_warning_not_a_stop(tmp_path):
    """Never block a deploy because the check itself could not run."""
    out = []
    rc = ap.main([str(tmp_path)], env={}, out=out.append)
    assert rc == 0
    assert any("no region" in line for line in out)

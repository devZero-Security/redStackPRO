"""Issue #17: a reboot has to actually retry a failed operator kit.

The box told the operator a reboot would redo the kit. On a live AWS range it
did not: the retry depended on the cloud re-running user data and EC2Launch did
not do it. The retry is now a scheduled task the script registers itself, which
does not depend on the provider.

Registering a SYSTEM task needs elevation, so the registration itself is proven
on a live range rather than here. What is pinned here is the logic around it,
including the trap that makes re-running the installer unsafe.
"""

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "src/redstackpro/assets/terraform/scripts/operator_setup.ps1"
          ).read_text(encoding="utf-8")


def test_a_failed_kit_registers_a_retry_task_and_a_clean_one_removes_it():
    assert "function Register-RspRetryTask" in SCRIPT
    assert "function Remove-RspRetryTask" in SCRIPT
    assert ("if ($rspFailed.Count -eq 0) { Remove-RspRetryTask } "
            "else { $rspRetryArmed = Register-RspRetryTask }") in SCRIPT


def test_the_task_runs_at_startup_as_system():
    """It has to run before anyone logs in, and install machine wide."""
    assert "New-ScheduledTaskTrigger -AtStartup" in SCRIPT
    assert '-UserId "SYSTEM"' in SCRIPT
    assert "-RunLevel Highest" in SCRIPT


def test_the_retry_does_not_carry_the_hosts_block():
    """The hosts step is Add-Content, so passing RSP_HOSTS again would append a
    duplicate block on every boot. The retry only needs the packages redone."""
    retry = SCRIPT.split("Set-Content -Path $RspRetryScript")[1].split('"@')[0]
    # the assignments, not the comment that explains why two are missing
    assigned = [line.split("=")[0].strip()
                for line in retry.splitlines()
                if "env:RSP_" in line and "=" in line
                and not line.strip().startswith("#")]
    assert any("RSP_OPERATOR" in a for a in assigned), assigned
    assert any("RSP_NODE" in a for a in assigned), assigned
    assert not any("RSP_HOSTS" in a for a in assigned), assigned
    assert not any("RSP_SSH_KEY" in a for a in assigned), assigned


def test_the_retry_keeps_its_own_copy_of_the_installer():
    """The boot wrapper leaves the installer in C:\\Windows\\Temp, which is not
    somewhere to depend on across a reboot."""
    assert "Copy-Item -Path $PSCommandPath -Destination $RspRetryInstaller" in SCRIPT
    assert '$RspRetryInstaller = "$RspRetryDir\\operator_setup.ps1"' in SCRIPT


def test_the_marker_promises_a_retry_only_when_one_is_armed():
    """The old text promised a reboot would redo it when nothing would. Saying
    the opposite when the task did register would be the same mistake."""
    assert "$(if ($rspRetryArmed) {" in SCRIPT
    assert "runs the kit again at startup" in SCRIPT
    assert "A reboot will NOT redo this" in SCRIPT
    # and it must no longer tell the operator the old, unqualified warning
    assert "Do not count on a reboot to redo it" not in SCRIPT


def test_the_script_still_exits_non_zero_so_the_done_marker_stays_off():
    """The boot wrapper keys its done marker off the exit code. If that changed,
    a provider that DOES re-run user data would stop retrying."""
    assert "exit 1" in SCRIPT


@pytest.mark.skipif(not hasattr(__import__("os"), "name") or __import__("os").name != "nt",
                    reason="needs Windows PowerShell to parse")
def test_the_script_parses_as_powershell():
    """A syntax error here only shows up on a live box, after a deploy."""
    import subprocess

    probe = (
        "$errs = $null; "
        "$null = [System.Management.Automation.Language.Parser]::ParseFile("
        "'%s', [ref]$null, [ref]$errs); "
        "if ($errs -and $errs.Count) { $errs[0].Message; exit 1 } else { exit 0 }"
        % str(ROOT / "src/redstackpro/assets/terraform/scripts/operator_setup.ps1"
              ).replace("'", "''")
    )
    out = subprocess.run(["powershell.exe", "-NoProfile", "-Command", probe],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr

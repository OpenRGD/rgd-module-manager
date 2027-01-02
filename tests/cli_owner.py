"""Independent Manager consumer. Exercise real approval, launch and abrupt owner loss."""
import fcntl
import os
from pathlib import Path
import sys
import termios

from proposal import parse
from rgd_module_manager import cli_execution as cli, installation as inst
from rgd_module_manager.jobs import JobJournal
from rgd_module_manager.lifecycle import Lifecycle
from rgd_module_manager.wheel_stage import WheelSource


def main():
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    folder, exe = map(Path, sys.argv[1:3])
    jid, boundary, *commands = sys.argv[3:]
    source = WheelSource(folder / "config.json", folder / "request.json", folder / "lock.json",
                         folder / "owner.json", exe)
    engine = inst.InstallationEngine.for_wheels(folder / "prefix", source)
    life = Lifecycle(JobJournal(engine))
    scope = {}
    if commands:
        if commands[1:] == ["--published"]:
            commands.pop()
            offer = life.cli_commands(jid)
            if commands[0] not in offer["profile"]["commands"] or offer["grants_authority"]:
                raise ValueError("CLI_OWNER_OFFER")
        else:
            scope["profile"] = folder / "commands.json"
        scope["command_id"] = commands[0]
    raw = life.prepare_cli(jid, policy=folder / "execution.json", **scope)
    append = cli._append

    def event(owner, kind, row):
        if kind == "CLI_TERMINAL" and boundary == "lost" and row["result"]["outcome"] == "SUCCEEDED":
            os._exit(83)
        append(owner, kind, row)
        if boundary == "intent" and kind == "CLI_INTENT":
            os._exit(81)
        if boundary == "dispatch" and kind == "CLI_DISPATCH":
            os._exit(82)

    cli._append = event
    try:
        summary, data = life.run_cli(raw)
    except inst.InstallError as exc:
        if boundary == "deny" and str(exc) == "CLI_APPROVAL_REQUIRED":
            return 80
        raise
    site = folder / "prefix"
    if (boundary != "success" or summary["result"]["outcome"] != "SUCCEEDED"
            or life.cli_status(parse(raw)["run_id"]) != summary
            or any(name in sys.modules for name in ("rgd_registry", "rgd_cognition", "tools.cli_publication"))
            or any(Path(path).resolve().is_relative_to(site)
                   for module in list(sys.modules.values()) if (path := getattr(module, "__file__", None)))):
        raise ValueError("CLI_OWNER_RESULT")
    if commands == ["demo"]:
        health = data["health"]
        if (not data["fixture_only"] or data["events"] != 4 or health["network_provider"] is not None
                or health["identity_status"] != "UNBOUND" or health["actuation_interface"]
                or health["counters"] != {"queued": 4, "processed": 4}):
            raise ValueError("CLI_OWNER_REPLAY")
    elif (data["mode"] != "LOCAL_READ_ONLY_CANDIDATE" or data["identity_status"] != "UNBOUND"
          or data["provider_enabled_by_status"] or data["may_actuate"]):
        raise ValueError("CLI_OWNER_STATUS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

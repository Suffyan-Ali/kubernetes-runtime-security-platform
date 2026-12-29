"""Repeat the safe admission and containment demonstration after governance verification."""
import argparse
import json
from governance import containment, reject, trusted
from monitor import monitor
from support import STATE, guard, k, require, report, wait
from workload import pod


def sensors():
    # Pod creation already occurred. This step only emits an explicit, harmless process marker.
    def observed():
        k("-n", "ledger", "exec", "observer", "--", "/ledger", "marker")
        f = k("-n", "falco", "logs", "ds/falco", "-c", "falco", "--since=20s").stdout
        t = k("-n", "tracee", "logs", "ds/tracee", "-c", "tracee", "--since=20s").stdout
        return (any("Ledger marker process" in x for x in f.splitlines()) and
                any("sched_process_exec" in x and "ledger" in x and "marker" in x for x in t.splitlines()))

    wait("kernel markers on both sensors", observed, 60)
    report("Kernel sensors", "Falco rule and Tracee exec marker observed in the same interval")


def demonstrate():
    endpoint = guard()
    require((STATE / "profile").read_text().strip() == "governance", "Use the governance profile")
    ref = trusted((STATE / "approved").read_text().strip())
    candidate = pod("demo", ref)
    k("create", "-f", "-", "--dry-run=server", body=json.dumps(candidate))
    del candidate["metadata"]["labels"]["owner"]
    require(reject(candidate, "ledger: owner"), "Missing owner did not trigger expected denial")
    report("Admission replay", "Approved dry run passed. Removing only the owner produced a policy denial.")
    containment(endpoint)
    monitor(1, 30)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sensors", action="store_true", help="requires an existing kernel sensor deployment")
    args = parser.parse_args()
    demonstrate()
    if args.sensors:
        sensors()

# SPDX-License-Identifier: BSD-3-Clause
"""Live admission probes, independent of existing budget reservations."""

import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from .profile import mac_headroom
from .executor import linux_limits
from .scheduler_lock import SchedulerError
from .commands import process


def available(root: Path) -> tuple[int, int, int, float]:
    cpus = os.cpu_count()
    if cpus is None or cpus <= 0:
        raise SchedulerError("CPU availability unknown")
    try:
        if sys.platform == "linux":
            data = Path("/proc/meminfo").read_text(encoding="ascii")
            matches = re.findall(r"^MemAvailable:\s+([0-9]+)\s+kB$", data, re.MULTILINE)
            if len(matches) != 1:
                raise ValueError("missing or ambiguous MemAvailable")
            memory = int(matches[0]) * 1024
            cpus, memory = linux_limits(cpus, memory)
        elif sys.platform == "darwin":
            hardware = process.check_output(
                [
                    "/usr/sbin/sysctl",
                    "-n",
                    "hw.memsize",
                    "kern.memorystatus_vm_pressure_level",
                ],
                text=True,
                timeout=2,
            )
            pressure = process.check_output(
                ["/usr/bin/memory_pressure", "-Q"],
                text=True,
                timeout=2,
                env={**os.environ, "LC_ALL": "C"},
            )
            memory = mac_headroom(hardware, pressure)
        elif sys.platform.startswith("freebsd"):
            page_size = int(
                process.check_output(
                    ["sysctl", "-n", "hw.pagesize"], text=True, timeout=2
                ).strip()
            )
            pages = int(
                process.check_output(
                    ["sysctl", "-n", "vm.stats.vm.v_free_count"], text=True, timeout=2
                ).strip()
            )
            if pages < 0 or page_size <= 0:
                raise ValueError("invalid memory page counters")
            memory = pages * page_size
        else:
            raise SchedulerError("measured memory unavailable")
        load = os.getloadavg()[0]
        free = shutil.disk_usage(root).free
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError) as error:
        raise SchedulerError("measured availability unknown") from error
    if memory < 0 or free < 0 or not math.isfinite(load):
        raise SchedulerError("invalid measured availability")
    return cpus, memory, free, load

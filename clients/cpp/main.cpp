// SPDX-License-Identifier: BSD-3-Clause
// Stream one request to the authoritative host-lease scheduler.
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

int main() {
    const char* module = std::getenv("VERIFIED_TOOLING_SCHEDULER_MODULE");
    if (module == nullptr) {
        module = "verified_tooling.host_lease.scheduler";
    } else if (std::strcmp(module, "verified_tooling.host_lease.scheduler") != 0 &&
               std::strcmp(module, "host_lease.scheduler") != 0) {
        std::fputs("unsupported host-lease scheduler module\n", stderr);
        return 2;
    }
    const char* python = std::getenv("VERIFIED_TOOLING_PYTHON");
    if (python == nullptr || *python == '\0') {
        python = "python3";
    }
    const char* const args[] = {python, "-B", "-m", module, nullptr};
#if defined(_WIN32)
    const auto result = _spawnvp(_P_WAIT, python, args);
    if (result != -1) {
        return static_cast<int>(result);
    }
#else
    // The scheduler owns the original process and all inherited streams.
    execvp(python, const_cast<char* const*>(args));
#endif
    std::fprintf(stderr, "could not launch host-lease scheduler: %s\n", std::strerror(errno));
    return 127;
}

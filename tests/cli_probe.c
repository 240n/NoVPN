/* Offline CLI benchmark target. No network connection or mark polling.
 * Capture completion of the very first sockets before validating SO_MARK. */
#define _GNU_SOURCE
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

int main(void)
{
    int fd[4];
    struct timespec done;
    fd[0] = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    fd[1] = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    fd[2] = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    fd[3] = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    assert(clock_gettime(CLOCK_MONOTONIC, &done) == 0);
    const char *route = getenv("NOVPN_ROUTE");
    assert(getuid() == 1000 && route);
    int via = strcmp(route, "vpn") == 0;
    assert(via || strcmp(route, "direct") == 0);
    assert(!via || (!getenv("NOVPN_DNS") && !getenv("SYSTEMD_NSS_RESOLVE_INTERFACE")));
    uint32_t expected = via ? 0u : 0x2024u;
    for (size_t i = 0; i < 4; ++i) {
        uint32_t mark;
        socklen_t len = sizeof(mark);
        assert(fd[i] >= 0);
        assert(getsockopt(fd[i], SOL_SOCKET, SO_MARK, &mark, &len) == 0);
        assert(len == sizeof(mark) && mark == expected);
        close(fd[i]);
    }
    printf("%s %" PRId64 "\n", route, (int64_t)done.tv_sec * 1000000000 + done.tv_nsec);
    return 0;
}

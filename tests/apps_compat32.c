/* 32-bit test client for the offline KVM guest. No real Steam credentials or code. */
#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

_Static_assert(sizeof(void *) == 4, "compile the compatibility fixture with -m32");

int main(int argc, char **argv) {
    assert(getuid() == 1000 && access("/novpn-lab", F_OK) == 0);
    FILE *f = fopen("/proc/cmdline", "r");
    char boot[1024];
    assert(f && fgets(boot, sizeof boot, f) && strstr(boot, "novpn.lab=1"));
    fclose(f);
    assert(argc == 2);
    int direct = strcmp(argv[1], "direct") == 0;
    int via = strcmp(argv[1], "via") == 0;
    assert(direct || via || strcmp(argv[1], "client") == 0);
    uint32_t expected = direct ? 0x2024 : (via ? 0 : 0x4a420004);
    struct sockaddr_in dest = {.sin_family = AF_INET, .sin_port = htons(6000)};
    assert(inet_pton(AF_INET, "198.51.100.40", &dest.sin_addr) == 1);
    const int kinds[] = {SOCK_DGRAM, SOCK_STREAM};
    for (unsigned i = 0; i < 2; i++) {
        int fd = socket(AF_INET, kinds[i], 0);
        uint32_t mark = UINT32_MAX;
        socklen_t len = sizeof mark;
        assert(fd >= 0);
        assert(getsockopt(fd, SOL_SOCKET, SO_MARK, &mark, &len) == 0 && len == sizeof mark);
        assert(mark == expected);
        struct timeval tv = {.tv_sec = 2};
        assert(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0);
        assert(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0);
        assert(connect(fd, (struct sockaddr *)&dest, sizeof dest) == 0);
        assert(send(fd, "hello", 5, 0) == 5);
        char reply[32] = {0};
        size_t n = direct ? 5 : 9;
        assert(recv(fd, reply, sizeof reply - 1, MSG_WAITALL) == (ssize_t)n);
        assert(strcmp(reply, direct ? "hello" : "vpn-hello") == 0);
        close(fd);
    }
    printf("i386 %s ok\n", argv[1]);
    return 0;
}

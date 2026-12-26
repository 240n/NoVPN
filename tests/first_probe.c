/* Offline guest fixture. One binary is used as Steam's launcher, an optional
 * pass-through overlay, and the game. It never binds, sends or connects.
 * The first thing the game does is create its own TCP and UDP sockets.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void open_sockets(int fd[4])
{
    fd[0] = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    fd[1] = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    fd[2] = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    fd[3] = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    for (int i = 0; i < 4; ++i) assert(fd[i] >= 0);
}

static void marks(const int fd[4])
{
    printf("[");
    for (int i = 0; i < 4; ++i) {
        uint32_t value = 0;
        socklen_t len = sizeof(value);
        assert(getsockopt(fd[i], SOL_SOCKET, SO_MARK, &value, &len) == 0);
        assert(len == sizeof(value));
        printf("%s%" PRIu32, i ? "," : "", value);
    }
    printf("]");
}

static void next(void)
{
    char line[64];
    fflush(stdout);
    assert(fgets(line, sizeof(line), stdin));
}

int main(int argc, char **argv)
{
    const char *name = basename(argv[0]);
    if (strcmp(name, "game") == 0) {
        int fd[4], fresh[4];
        struct timespec now;
        open_sockets(fd);
        assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
        assert(getuid() == 1000 && argc == 6);
        assert(strcmp(argv[1], "two words") == 0 && !*argv[2]);
        assert(strcmp(argv[3], "$literal;*") == 0);
        assert(strcmp(argv[4], "argument 0") == 0 && strcmp(argv[5], "argument 1") == 0);
        assert(strcmp(getenv("NOVPN_GAME_ID"), "570") == 0);
        printf("[%" PRId64 ",", (int64_t)now.tv_sec * 1000000000 + now.tv_nsec);
        marks(fd);
        printf("]\n");
        next();
        /* While the original four remain open, take a fresh set. */
        open_sockets(fresh);
        printf("[");
        marks(fd);
        printf(",");
        marks(fresh);
        printf("]\n");
        return 0;
    }
    assert(getuid() == 1000 && argc >= 3);
    int index = 1;
    if (strcmp(name, "steam-launch-wrapper") == 0) {
        assert(strcmp(argv[index++], "--") == 0);
        printf("%d\n", (int)getpid());
        next(); /* the guest moves this process, even if SCOPE was 0 */
    } else if (strcmp(name, "bgmod") == 0) {
        assert(strcmp(argv[index++], "--") == 0);
    } else if (strcmp(name, "reaper") == 0) {
        assert(strcmp(argv[index++], "SteamLaunch") == 0);
        assert(strcmp(argv[index++], "AppId=570") == 0);
        assert(strcmp(argv[index++], "--") == 0);
    } else {
        assert(strcmp(name, "gamemoderun") == 0);
    }
    execvp(argv[index], argv + index);
    perror("execvp");
    return 1;
}

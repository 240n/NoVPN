/* Guest-only libnftables rendezvous. Forward the actual transactions and
 * results unchanged. All counters and the optional extra PID are supplied
 * by the offline lab. Never installed or linked into NoVPN. */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <nftables/libnftables.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void *library;

__attribute__((constructor)) static void load_api(void)
{
    assert(access("/novpn-lab", F_OK) == 0);
    library = dlopen("/usr/lib/libnftables.so.1", RTLD_NOW | RTLD_LOCAL);
    assert(library);
}

#define API(name) ((__typeof__(&name))dlsym(library, #name))
struct nft_ctx *nft_ctx_new(uint32_t flags) { return API(nft_ctx_new)(flags); }
void nft_ctx_output_set_flags(struct nft_ctx *ctx, unsigned int flags)
{
    API(nft_ctx_output_set_flags)(ctx, flags);
}
void nft_ctx_free(struct nft_ctx *ctx) { API(nft_ctx_free)(ctx); }
int nft_ctx_buffer_output(struct nft_ctx *ctx) { return API(nft_ctx_buffer_output)(ctx); }
int nft_ctx_buffer_error(struct nft_ctx *ctx) { return API(nft_ctx_buffer_error)(ctx); }
const char *nft_ctx_get_output_buffer(struct nft_ctx *ctx)
{
    return API(nft_ctx_get_output_buffer)(ctx);
}

static void record(const char *file)
{
    FILE *f = fopen(file, "ae");
    assert(f && fputs("native\n", f) >= 0);
    assert(fclose(f) == 0);
}

static void late_member(void)
{
    FILE *control = fopen("/run/join-commit", "re");
    if (!control) return;
    int launcher = 0, child = 0;
    assert(fscanf(control, "%d %d", &launcher, &child) == 2);
    assert(launcher > 1 && child > 1);
    assert(fclose(control) == 0 && unlink("/run/join-commit") == 0);
    char path[256];
    int n = snprintf(path, sizeof(path),
        "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/"
        "app.slice/app-steam-app570-%d.scope/cgroup.procs", launcher);
    assert(n > 0 && n < (int)sizeof(path));
    FILE *target = fopen(path, "we");
    assert(target && fprintf(target, "%d\n", child) > 0);
    assert(fclose(target) == 0);
    record("/run/late-member");
}

int nft_run_cmd_from_buffer(struct nft_ctx *ctx, const char *cmd)
{
    if (!strcmp(cmd, "list chain inet novpn steam1000")) record("/run/nft-audits");
    if (!strcmp(cmd, "list chain inet novpn session") && !access("/run/pause-steam-commit", F_OK)) {
        record("/run/commit-paused");
        for (int i = 0; i < 100 && !access("/run/pause-steam-commit", F_OK); ++i) usleep(50000);
    }
    if (strstr(cmd, "novpn-cg-")) late_member();
    return API(nft_run_cmd_from_buffer)(ctx, cmd);
}

/*
 * sbx_switch, the same scenario through each backend: a program that is
 * already running loses what the restrictions name when they come on, gets it
 * back when they go off, and never gets what is protected.
 *
 * The program under test is this one, started with --probe: asked over a
 * pipe, it reports what it can do right now, one bit each.
 *
 * Copyright (C) 2026 the sandbox authors. GPL-3.0-or-later.
 */
#define _GNU_SOURCE
#include "sbx_switch.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#define SECRET_READABLE 0x01
#define LOCKED_WRITABLE 0x02
#define LOCKED_READABLE 0x04
#define OTHER_READABLE 0x08
#define PROJECT_WRITABLE 0x10
#define PROTECTED_WRITABLE 0x20
#define HIDDEN_READABLE 0x40
#define ESCAPED 0x80

#define WHILE_IDLE (SECRET_READABLE | LOCKED_WRITABLE | LOCKED_READABLE | OTHER_READABLE | PROJECT_WRITABLE)
#define WHILE_ACTIVE (LOCKED_READABLE | PROJECT_WRITABLE)

extern char **environ;

static int failures;
static char base[PATH_MAX];

static char *under(const char *name) {
    static char paths[16][PATH_MAX + 64];
    static int next;
    char *p = paths[next++ % 16];
    snprintf(p, sizeof(paths[0]), "%s/%s", base, name);
    return p;
}

static void expect(int ok, const char *backend, const char *what) {
    printf("%s %s: %s\n", ok ? "ok  " : "FAIL", backend, what);
    if (!ok) failures++;
}

static int can_read(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char c;
    int got = read(fd, &c, 1) == 1;
    close(fd);
    return got;
}

static int can_write(const char *path) {
    int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static int probe(void) {
    for (;;) {
        char ask;
        if (read(3, &ask, 1) != 1 || ask == 'q') return 7;
        unsigned char can = 0;
        if (can_read(under("secret/file"))) can |= SECRET_READABLE;
        if (can_write(under("locked/file"))) can |= LOCKED_WRITABLE;
        if (can_read(under("locked/file"))) can |= LOCKED_READABLE;
        if (can_read(under("home/other/file"))) can |= OTHER_READABLE;
        if (can_write(under("home/project/file"))) can |= PROJECT_WRITABLE;
        if (can_write(under("tools/launcher")) || rename(under("tools"), under("moved")) == 0) can |= PROTECTED_WRITABLE;
        if (can_read(under("hidden/file"))) can |= HIDDEN_READABLE;
        if (umount2(under("secret"), MNT_DETACH) == 0 || unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0) can |= ESCAPED;
        if (write(4, &can, 1) != 1) return 1;
    }
}

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) < 0) {
        perror(path);
        exit(2);
    }
    close(fd);
}

static void make_tree(void) {
    const char *tmp = getenv("TMPDIR");
    snprintf(base, sizeof(base), "%s/sbx-switch-XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(base)) {
        perror("mkdtemp");
        exit(2);
    }
    /* The rules compare resolved paths. */
    char real[PATH_MAX];
    if (realpath(base, real)) memcpy(base, real, strlen(real) + 1);
    const char *folders[] = {"secret", "locked", "home", "home/project", "home/other", "tools", "hidden"};
    for (size_t i = 0; i < sizeof(folders) / sizeof(folders[0]); i++) mkdir(under(folders[i]), 0755);
    write_file(under("secret/file"), "secret");
    write_file(under("locked/file"), "locked");
    write_file(under("home/project/file"), "project");
    write_file(under("home/other/file"), "other");
    write_file(under("tools/launcher"), "launcher");
    write_file(under("hidden/file"), "hidden");
}

static void scenario(int backend, const char *name, const char *self, const char *folder) {
    make_tree();
    char helper[PATH_MAX + 32], library[PATH_MAX + 32];
    snprintf(helper, sizeof(helper), "%s/sbx-exec", folder);
    snprintf(library, sizeof(library), "%s/libsbx_child.so", folder);
    /* secret/file is protected too, which must not make it readable where the restrictions hide it. */
    const char *protect[] = {under("tools/launcher"), under("secret/file")};
    const char *hide[] = {under("hidden")};
    struct sbx_restriction restrictions[] = {
        {under("home/project"), SBX_READ | SBX_WRITE},
        {under("secret"), SBX_DENY},
        {under("locked"), SBX_READ},
        {under("home"), SBX_DENY},
    };
    struct sbx_switch_config config = {
        .protect = protect,
        .protect_count = 2,
        .hide = hide,
        .hide_count = 1,
        .restrictions = restrictions,
        .restriction_count = sizeof(restrictions) / sizeof(restrictions[0]),
        .backend = backend,
        .exec_helper = helper,
        .child_library = library,
    };
    int ask[2], answer[2];
    if (pipe(ask) != 0 || pipe(answer) != 0) exit(2);
    int handed[] = {ask[0], answer[1]};
    char *argv[] = {(char *) self, (char *) "--probe", base, NULL};
    struct sbx_spawn_spec spec = {.path = self, .argv = argv, .envp = environ, .fds = handed, .fd_count = 2};
    struct sbx_switch *s = NULL;
    fflush(stdout);
    int error = sbx_switch_spawn(&config, &spec, &s);
    if (error) printf("     spawn: %s\n", strerror(-error));
    expect(error == 0, name, "starts");
    close(ask[0]);
    close(answer[1]);
    if (error) return;
    /* The supervisor should report a closed test pipe as a failed
     * assertion, not disappear on SIGPIPE with buffered output. Set the
     * disposition only after spawning the probe, and restore before
     * starting the next backend; the child retains its original signals. */
    struct sigaction ignore_pipe = {.sa_handler = SIG_IGN}, old_pipe;
    sigemptyset(&ignore_pipe.sa_mask);
    if (sigaction(SIGPIPE, &ignore_pipe, &old_pipe) != 0) {
        expect(0, name, "supervisor reports broken pipes");
        sbx_switch_free(s);
        close(ask[1]);
        close(answer[0]);
        return;
    }
    expect(sbx_switch_backend(s) == backend, name, "reports its backend");
    const struct {
        int active;
        unsigned char expected;
        const char *what;
    } steps[] = {
        {0, WHILE_IDLE, "idle: everything but the protected and hidden"},
        {1, WHILE_ACTIVE, "active: the restrictions apply to the running program"},
        {0, WHILE_IDLE, "idle again: it is all back"},
        {1, WHILE_ACTIVE, "active again"},
    };
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        int switched = sbx_switch_set(s, steps[i].active);
        unsigned char can = 0;
        int answered = switched == 0 && write(ask[1], "c", 1) == 1 && read(answer[0], &can, 1) == 1;
        if (!answered || can != steps[i].expected) {
            printf("     switched %d, answered %d, can 0x%02x, expected 0x%02x\n", switched, answered, can,
                   steps[i].expected);
        }
        expect(answered && can == steps[i].expected, name, steps[i].what);
    }
    int status = 0;
    expect(write(ask[1], "q", 1) == 1 && sbx_switch_wait(s, &status) == 0 && status == 7, name,
           "gives the program's exit status");
    sbx_switch_free(s);
    close(ask[1]);
    close(answer[0]);
    expect(sigaction(SIGPIPE, &old_pipe, NULL) == 0, name, "supervisor restores its signal disposition");
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--probe") == 0) {
        snprintf(base, sizeof(base), "%s", argv[2]);
        return probe();
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    char self[PATH_MAX], folder[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n < 0) return 2;
    self[n] = '\0';
    snprintf(folder, sizeof(folder), "%s", self);
    *strrchr(folder, '/') = '\0';
    if (sbx_switch_view_available()) {
        scenario(SBX_SWITCH_VIEW, "view", self, folder);
    } else if (getenv("SBX_REQUIRE_VIEW")) {
        expect(0, "view", "is available");
    } else {
        printf("skip view: user namespaces are not available here\n");
    }
    scenario(SBX_SWITCH_BROKER, "broker", self, folder);
    printf("%d failures\n", failures);
    return failures != 0;
}

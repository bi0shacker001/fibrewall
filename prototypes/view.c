/*
 * Prototype: a sandbox made of the process's own view of the filesystem,
 * whose rules are changed from outside while it runs. The kernel enforces
 * them, so no call has to be sent anywhere.
 *
 * The supervisor makes a user and mount namespace and keeps the power to
 * mount in it; the confined program gets none. "Idle" hides nothing but still
 * keeps the sandbox's files read-only. "Active" adds mounts that hide or lock
 * folders, and going idle removes them.
 *
 * The program below is both: it starts as the supervisor and runs itself as
 * the confined program, which checks what it can and cannot do.
 *
 *   cc -O2 -Wall -Wextra -o view prototypes/view.c && ./view
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef __NR_mount_setattr
#define __NR_mount_setattr 442
#endif
#define ATTR_RDONLY 0x00000001
#define RECURSIVE 0x8000

static char base[256];

static char *under(const char *name) {
    static char paths[8][512];
    static int next;
    char *p = paths[next++ % 8];
    snprintf(p, sizeof(paths[0]), "%s/%s", base, name);
    return p;
}

static void must(int ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "view: %s: %s\n", what, strerror(errno));
        exit(2);
    }
}

static void write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    must(fd >= 0 && write(fd, text, strlen(text)) >= 0, path);
    close(fd);
}

/* ---- The supervisor's tools ---- */

static void read_only(const char *path) {
    must(mount(path, path, NULL, MS_BIND | MS_REC, NULL) == 0, "bind");
    struct { uint64_t set, clear, propagation, userns; } attr = {.set = ATTR_RDONLY};
    must(syscall(__NR_mount_setattr, AT_FDCWD, path, RECURSIVE, &attr, sizeof(attr)) == 0, "mount_setattr");
}

/* A mount point cannot be renamed, so pinning a folder keeps what is protected inside it at its name. */
static void pin(const char *path) {
    must(mount(path, path, NULL, MS_BIND | MS_REC, NULL) == 0, "pin");
}

static void hide(const char *folder) {
    must(mount("hidden", folder, "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV, "size=4k,mode=000") == 0, "hide");
}

/* Everything in folder disappears but keep, which is inside it. */
static void hide_all_but(const char *folder, const char *keep) {
    int held = open(keep, O_PATH | O_DIRECTORY);
    must(held >= 0, "open kept folder");
    must(mount("hidden", folder, "tmpfs", MS_NOSUID | MS_NODEV, "size=64k,mode=755") == 0, "hide around");
    must(mkdir(keep, 0755) == 0, "mount point for kept folder");
    char from[64];
    snprintf(from, sizeof(from), "/proc/self/fd/%d", held);
    must(mount(from, keep, NULL, MS_BIND | MS_REC, NULL) == 0, "bring kept folder back");
    must(mount(NULL, folder, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) == 0, "seal");
    close(held);
}

static void reveal(const char *path) { must(umount2(path, MNT_DETACH) == 0, "reveal"); }

static void activate(void) {
    hide(under("secret"));
    read_only(under("locked"));
    hide_all_but(under("home"), under("home/project"));
}

static void idle(void) {
    reveal(under("home"));
    reveal(under("locked"));
    reveal(under("secret"));
}

/* ---- Taking the power away from the confined program ---- */

static void confine(void) {
    must(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "no_new_privs");
    struct __user_cap_header_struct header = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct none[2] = {{0}};
    must(syscall(SYS_capset, &header, none) == 0, "drop capabilities");
#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define REFUSE(nr, error) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (error))
    /* A namespace of its own would be a copy that later rules never reach. */
    struct sock_filter filter[] = {
        LOAD(nr),
        REFUSE(__NR_unshare, EPERM),
        REFUSE(__NR_setns, EPERM),
        REFUSE(__NR_ptrace, EPERM),
        /* ENOSYS makes libraries fall back to clone, whose flags can be read. */
        REFUSE(435 /* clone3 */, ENOSYS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 3),
        LOAD(args[0]),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_NEWUSER | CLONE_NEWNS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {.len = sizeof(filter) / sizeof(filter[0]), .filter = filter};
    must(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0, "seccomp");
}

/* ---- The confined program ---- */

static int failures;
static void expect(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}

static int can_read(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    char c;
    int got = read(fd, &c, 1) == 1;
    close(fd);
    return got;
}

static int can_write(const char *path) {
    int fd = open(path, O_WRONLY | O_APPEND);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static double now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static void timings(const char *label) {
    enum { N = 200000 };
    char *file = under("home/project/file");
    struct stat st;
    double t = now_us();
    for (int i = 0; i < N; i++) if (stat(file, &st) != 0) failures++;
    double one_stat = (now_us() - t) / N;
    t = now_us();
    for (int i = 0; i < N; i++) {
        int fd = open(file, O_RDONLY);
        if (fd < 0) failures++;
        else close(fd);
    }
    printf("time %-28s stat %6.2f us   open+close %6.2f us\n", label, one_stat, (now_us() - t) / N);
}

/* Asks the supervisor to switch. A real one takes this from the app, never from the program. */
static void request(int to, int from, char what) {
    char done;
    fflush(stdout);
    must(write(to, &what, 1) == 1 && read(from, &done, 1) == 1, "switch");
}

static int confined(int to, int from) {
    expect(can_read(under("secret/file")), "idle: the secret can be read");
    expect(can_write(under("locked/file")), "idle: the folder to be locked can be written");
    expect(can_read(under("home/other/file")), "idle: other folders can be read");
    expect(!can_write(under("tools/sandbox/launcher")), "idle: the sandbox's own file cannot be written");
    expect(unlink(under("tools/sandbox/launcher")) != 0, "idle: nor removed");
    expect(rename(under("tools/sandbox"), under("tools/moved")) != 0, "idle: nor its folder moved aside");
    expect(rename(under("tools"), under("moved-tools")) != 0, "idle: nor the folder above that");
    timings("sandbox idle");

    /* Things already in hand when the rules tighten. */
    int held_file = open(under("secret/file"), O_RDONLY);
    int held_folder = open(base, O_PATH | O_DIRECTORY);
    must(chdir(under("home/project")) == 0, "chdir");

    request(to, from, 'a');
    expect(!can_read(under("secret/file")), "active: the secret is hidden from a program already running");
    expect(openat(held_folder, "secret/file", O_RDONLY) < 0, "active: also through a folder opened before");
    expect(!can_write(under("locked/file")), "active: the locked folder cannot be written");
    expect(can_read(under("locked/file")), "active: but can be read");
    expect(!can_read(under("home/other/file")), "active: folders beside the project are hidden");
    expect(can_write(under("home/project/file")), "active: the project can be written");
    expect(!can_write(under("tools/sandbox/launcher")), "active: the sandbox's own file cannot be written");
    expect(umount2(under("secret"), MNT_DETACH) != 0, "active: the program cannot unmount the rules");
    expect(unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0, "active: nor make itself a namespace without them");
    char c;
    printf("note a file opened before activating is %s\n",
           pread(held_file, &c, 1, 0) == 1 ? "still readable" : "no longer readable");
    printf("note from a working folder entered before, ../other is %s\n",
           can_read("../other/file") ? "still reachable" : "hidden");
    timings("sandbox active");

    request(to, from, 'i');
    expect(can_read(under("secret/file")), "idle again: the secret is back");
    expect(can_write(under("locked/file")), "idle again: the folder is writable");
    expect(can_read(under("home/other/file")), "idle again: other folders are back");

    request(to, from, 'a');
    expect(!can_read(under("secret/file")), "active a second time: hidden again");
    request(to, from, 'q');
    return failures != 0;
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "--confined") == 0) {
        snprintf(base, sizeof(base), "%s", argv[2]);
        return confined(atoi(argv[3]), atoi(argv[4]));
    }
    const char *tmp = getenv("TMPDIR");
    snprintf(base, sizeof(base), "%s/view-XXXXXX", tmp && *tmp ? tmp : "/tmp");
    must(mkdtemp(base) != NULL, "mkdtemp");
    const char *folders[] = {"secret", "locked", "home", "home/project", "home/other", "tools", "tools/sandbox"};
    for (size_t i = 0; i < sizeof(folders) / sizeof(folders[0]); i++) must(mkdir(under(folders[i]), 0755) == 0, "mkdir");
    write_file(under("secret/file"), "secret");
    write_file(under("locked/file"), "locked");
    write_file(under("home/project/file"), "project");
    write_file(under("home/other/file"), "other");
    write_file(under("tools/sandbox/launcher"), "the sandbox");

    printf("without a sandbox:\n");
    timings("no sandbox");

    uid_t uid = getuid();
    gid_t gid = getgid();
    char map[64];
    must(unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0, "unshare (are user namespaces allowed here?)");
    write_file("/proc/self/setgroups", "deny");
    snprintf(map, sizeof(map), "%u %u 1", uid, uid);
    write_file("/proc/self/uid_map", map);
    snprintf(map, sizeof(map), "%u %u 1", gid, gid);
    write_file("/proc/self/gid_map", map);
    must(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0, "make mounts private");
    /* The part that no mode lifts. */
    pin(base);
    pin(under("tools"));
    read_only(under("tools/sandbox"));

    int up[2], down[2];
    must(pipe(up) == 0 && pipe(down) == 0, "pipe");
    fflush(stdout);
    pid_t child = fork();
    must(child >= 0, "fork");
    if (child == 0) {
        close(up[0]);
        close(down[1]);
        /* Re-enter the folder, so the working folder is on the pinned mount. */
        must(chdir("/") == 0, "chdir");
        confine();
        char to[16], from[16];
        snprintf(to, sizeof(to), "%d", up[1]);
        snprintf(from, sizeof(from), "%d", down[0]);
        execl("/proc/self/exe", "view", "--confined", base, to, from, (char *) NULL);
        must(0, "exec");
    }
    close(up[1]);
    close(down[0]);
    char what;
    while (read(up[0], &what, 1) == 1) {
        double t = now_us();
        if (what == 'a') activate();
        else if (what == 'i') idle();
        if (what != 'q') printf("time switching to %-6s %.0f us\n", what == 'a' ? "active" : "idle", now_us() - t);
        fflush(stdout);
        must(write(down[1], "k", 1) == 1, "reply");
        if (what == 'q') break;
    }
    int status = 0;
    waitpid(child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

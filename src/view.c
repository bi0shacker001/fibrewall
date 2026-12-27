/*
 * The view backend: a supervisor process makes a user and mount namespace,
 * starts the program in it with no capabilities, and keeps for itself the
 * power to mount. Protected paths are bound read-only; restrictions are
 * mounts it adds and removes while the program runs.
 *
 * The program may not make namespaces of its own: a copy of the mounts taken
 * before a switch would never see the restrictions.
 *
 * Between fork and exec only system calls and code that does not allocate are
 * used, since the host may have other threads.
 *
 * Copyright (C) 2026 the sandbox authors. GPL-3.0-or-later.
 */
#define _GNU_SOURCE
#include "view.h"
#include "internal.h"

#include <errno.h>
#include <unistd.h>

#if defined(__ANDROID__) || !(defined(__x86_64__) || defined(__aarch64__))

/* Apps may not make namespaces, and the filter below is written for two architectures. */
int sbx_switch_view_available(void) { return 0; }

int sbx_view_spawn(const struct sbx_switch_config *config, const struct sbx_spawn_spec *spec, pid_t *pid,
                   int *control) {
    (void) config;
    (void) spec;
    (void) pid;
    (void) control;
    return -ENOSYS;
}

#else

#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#ifndef __NR_mount_setattr
#define __NR_mount_setattr 442
#endif
#ifndef __NR_clone3
#define __NR_clone3 435
#endif
#define ATTR_RDONLY 0x00000001
#define AT_TREE 0x8000 /* AT_RECURSIVE */

#define RESTRICTIONS_MAX 128
#define OWN_MAX 16

struct view {
    const struct sbx_switch_config *config;
    unsigned order[RESTRICTIONS_MAX]; /* the restrictions, parents before what is inside them */
    int held[RESTRICTIONS_MAX];       /* the originals, opened before anything covered them */
    int active;
};

static int bind_over(const char *from, const char *to) {
    return mount(from, to, NULL, MS_BIND | MS_REC, NULL) == 0 ? 0 : -errno;
}

static int make_read_only(const char *path) {
    struct {
        uint64_t set, clear, propagation, userns;
    } attr = {.set = ATTR_RDONLY};
    return syscall(__NR_mount_setattr, AT_FDCWD, path, AT_TREE, &attr, sizeof(attr)) == 0 ? 0 : -errno;
}

static int is_folder(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* path is inside folder. */
static int inside(const char *path, const char *folder) {
    size_t n = strlen(folder);
    if (strcmp(folder, "/") == 0) return path[1] != '\0';
    return strncmp(path, folder, n) == 0 && path[n] == '/';
}

/* A folder becomes empty and closed; a file reads as nothing. */
static int cover(const char *path, int keeps_something) {
    if (!is_folder(path)) {
        int error = bind_over("/dev/null", path);
        return error ? error : make_read_only(path);
    }
    unsigned long flags = MS_NOSUID | MS_NODEV | (keeps_something ? 0 : MS_RDONLY);
    return mount("hidden", path, "tmpfs", flags, keeps_something ? "size=64k,mode=755" : "size=4k,mode=000") == 0
               ? 0
               : -errno;
}

/* Makes the empty folders (or file) a kept path is mounted on, inside a cover. */
static int make_place(const char *path, const char *cover_path, int folder) {
    char step[PATH_MAX];
    size_t length = strlen(path);
    if (length >= sizeof(step)) return -ENAMETOOLONG;
    memcpy(step, path, length + 1);
    for (char *slash = step + strlen(cover_path) + 1; (slash = strchr(slash, '/')) != NULL; slash++) {
        *slash = '\0';
        if (mkdir(step, 0755) != 0 && errno != EEXIST) return -errno;
        *slash = '/';
    }
    if (folder) return mkdir(step, 0755) == 0 || errno == EEXIST ? 0 : -errno;
    int fd = open(step, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return errno == EEXIST ? 0 : -errno;
    close(fd);
    return 0;
}

static const struct sbx_restriction *nth(const struct view *v, unsigned i) {
    return &v->config->restrictions[v->order[i]];
}

/* The nearest restriction around the i-th, or -1. */
static int around(const struct view *v, unsigned i) {
    for (int j = (int) i - 1; j >= 0; j--) {
        if (inside(nth(v, i)->path, nth(v, (unsigned) j)->path)) return j;
    }
    return -1;
}

static int activate(struct view *v) {
    unsigned count = (unsigned) v->config->restriction_count;
    for (unsigned i = 0; i < count; i++) {
        v->held[i] = open(nth(v, i)->path, O_PATH | O_CLOEXEC);
        if (v->held[i] < 0) return -errno;
    }
    v->active = 1;
    for (unsigned i = 0; i < count; i++) {
        const struct sbx_restriction *r = nth(v, i);
        int outer = around(v, i);
        int in_cover = outer >= 0 && nth(v, (unsigned) outer)->mode == SBX_DENY;
        int error = 0;
        if (r->mode == SBX_DENY) {
            if (in_cover) continue; /* already gone */
            int keeps = 0;
            for (unsigned k = i + 1; k < count; k++) keeps |= nth(v, k)->mode != SBX_DENY && inside(nth(v, k)->path, r->path);
            error = cover(r->path, keeps);
        } else {
            char from[64];
            snprintf(from, sizeof(from), "/proc/self/fd/%d", v->held[i]);
            struct stat st;
            if (fstat(v->held[i], &st) != 0) return -errno;
            if (in_cover) error = make_place(r->path, nth(v, (unsigned) outer)->path, S_ISDIR(st.st_mode));
            if (!error) error = bind_over(from, r->path);
            if (!error && !(r->mode & SBX_WRITE)) error = make_read_only(r->path);
        }
        if (error) return error;
    }
    /* Covers that had to take mount points are closed once they are filled. */
    for (unsigned i = 0; i < count; i++) {
        if (nth(v, i)->mode != SBX_DENY || !is_folder(nth(v, i)->path)) continue;
        if (mount(NULL, nth(v, i)->path, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0) {
            return -errno;
        }
    }
    return 0;
}

static int go_idle(struct view *v) {
    for (unsigned i = (unsigned) v->config->restriction_count; i-- > 0;) {
        const struct sbx_restriction *r = nth(v, i);
        int outer = around(v, i);
        /* What sits inside another restriction goes when that one is removed. */
        if (outer < 0 && umount2(r->path, MNT_DETACH) != 0) return -errno;
        close(v->held[i]);
    }
    v->active = 0;
    return 0;
}

/* A mount point cannot be renamed: pinning every folder above a path keeps the path where it is. */
static int pin_above(const char *path) {
    char step[PATH_MAX];
    size_t length = strlen(path);
    if (length >= sizeof(step)) return -ENAMETOOLONG;
    memcpy(step, path, length + 1);
    for (char *slash = step + 1; (slash = strchr(slash, '/')) != NULL; slash++) {
        *slash = '\0';
        int error = bind_over(step, step);
        *slash = '/';
        if (error) return error;
    }
    return 0;
}

static int protect_path(const char *path) {
    int error = pin_above(path);
    if (!error) error = bind_over(path, path);
    return error ? error : make_read_only(path);
}

static int write_proc(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, text, strlen(text));
    int error = n < 0 ? -errno : 0;
    close(fd);
    return error;
}

static int enter_namespaces(void) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    /* A host that is not dumpable could not write its own maps. */
    prctl(PR_SET_DUMPABLE, 1);
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) return -errno;
    char map[64];
    int error = write_proc("/proc/self/setgroups", "deny");
    snprintf(map, sizeof(map), "%u %u 1", (unsigned) uid, (unsigned) uid);
    if (!error) error = write_proc("/proc/self/uid_map", map);
    snprintf(map, sizeof(map), "%u %u 1", (unsigned) gid, (unsigned) gid);
    if (!error) error = write_proc("/proc/self/gid_map", map);
    if (!error && mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) error = -errno;
    return error;
}

int sbx_switch_view_available(void) {
    pid_t child = fork();
    if (child < 0) return 0;
    if (child == 0) _exit(enter_namespaces() == 0 ? 0 : 1);
    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return 0;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* Takes from the program every way of changing its mounts or leaving them. */
static int confine_program(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -errno;
    struct __user_cap_header_struct header = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct none[2];
    memset(none, 0, sizeof(none));
    if (syscall(SYS_capset, &header, none) != 0) return -errno;
#if defined(__x86_64__)
#define NATIVE_ARCH AUDIT_ARCH_X86_64
#else
#define NATIVE_ARCH AUDIT_ARCH_AARCH64
#endif
#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define RETURN(value) BPF_STMT(BPF_RET | BPF_K, value)
#define REFUSE(nr, error) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1), RETURN(SECCOMP_RET_ERRNO | (error))
    struct sock_filter filter[] = {
        /* Another architecture's numbers would slip past every line below. */
        LOAD(arch),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_ARCH, 1, 0),
        RETURN(SECCOMP_RET_ERRNO | EPERM),
        LOAD(nr),
#if defined(__x86_64__)
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1), /* x32 */
        RETURN(SECCOMP_RET_ERRNO | EPERM),
#endif
        REFUSE(__NR_unshare, EPERM),
        REFUSE(__NR_setns, EPERM),
        REFUSE(__NR_ptrace, EPERM),
        /* ENOSYS makes libraries fall back to clone, whose flags can be read. */
        REFUSE(__NR_clone3, ENOSYS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 3),
        LOAD(args[0]),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_NEWUSER | CLONE_NEWNS, 0, 1),
        RETURN(SECCOMP_RET_ERRNO | EPERM),
        RETURN(SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {.len = sizeof(filter) / sizeof(filter[0]), .filter = filter};
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0 ? 0 : -errno;
}

static int start_program(const struct sbx_spawn_spec *spec, pid_t *pid_out) {
    int report[2];
    if (pipe2(report, O_CLOEXEC) != 0) return -errno;
    pid_t supervisor = getpid();
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        close(report[0]);
        int rep = report[1];
        /* The working folder is re-entered by name, so it is on the mounts made above. */
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd)) && chdir(cwd) != 0 && chdir("/") != 0) _exit(127);
        sbx_child_setup(spec, supervisor, &rep, -1, NULL);
        int error = confine_program();
        if (!error) {
            char *const empty[] = {NULL};
            execve(spec->path, spec->argv, spec->envp ? spec->envp : empty);
            error = -errno;
        }
        int code = -error;
        ssize_t ignored = write(rep, &code, sizeof(code));
        (void) ignored;
        _exit(127);
    }
    close(report[1]);
    int code = 0;
    ssize_t n;
    do n = read(report[0], &code, sizeof(code));
    while (n < 0 && errno == EINTR);
    close(report[0]);
    if (n == (ssize_t) sizeof(code)) {
        waitpid(pid, NULL, 0);
        return -code;
    }
    *pid_out = pid;
    return 0;
}

static int setup(struct view *v) {
    const struct sbx_switch_config *config = v->config;
    int error = enter_namespaces();
    for (size_t i = 0; !error && i < config->protect_count; i++) error = protect_path(config->protect[i]);
    const char *own[OWN_MAX];
    unsigned own_count = sbx_own_files(own, OWN_MAX);
    for (unsigned i = 0; !error && i < own_count; i++) {
        if (access(own[i], F_OK) == 0) error = protect_path(own[i]);
    }
    /* The two programs the other backend loads: the same files, kept the same way. */
    const char *beside[] = {config->exec_helper, config->child_library};
    for (unsigned i = 0; !error && i < 2; i++) {
        if (beside[i] && access(beside[i], F_OK) == 0) error = protect_path(beside[i]);
    }
    for (size_t i = 0; !error && i < config->hide_count; i++) {
        /* Nothing there is nothing to hide. */
        if (access(config->hide[i], F_OK) == 0) error = cover(config->hide[i], 0);
    }
    if (!error && config->start_active) error = activate(v);
    return error;
}

/* Runs until the program ends, doing what the host asks; ends with the program's status. */
static void supervise(struct view *v, int control, pid_t program) {
    /* A terminal signals the whole group. What it means is the program's to decide, not the supervisor's. */
    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    for (;;) {
        int status = 0;
        if (waitpid(program, &status, WNOHANG) == program) {
            _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
        }
        struct pollfd wait = {.fd = control, .events = POLLIN};
        if (poll(&wait, 1, 50) <= 0) continue;
        unsigned char command[2] = {0, 0};
        ssize_t n = recv(control, command, sizeof(command), 0);
        if (n <= 0) break; /* the host is gone, and the program goes with it */
        int32_t result = 0;
        if (command[0] == SBX_VIEW_ACTIVATE && !v->active) result = activate(v);
        else if (command[0] == SBX_VIEW_IDLE && v->active) result = go_idle(v);
        else if (command[0] == SBX_VIEW_SIGNAL) result = kill(program, command[1]) == 0 ? 0 : -errno;
        if (send(control, &result, sizeof(result), MSG_NOSIGNAL) != (ssize_t) sizeof(result)) break;
        /* Half switched is neither: stop the program rather than guess. */
        if (result != 0 && command[0] != SBX_VIEW_SIGNAL) break;
    }
    kill(program, SIGKILL);
    _exit(125);
}

int sbx_view_spawn(const struct sbx_switch_config *config, const struct sbx_spawn_spec *spec, pid_t *pid_out,
                   int *control_out) {
    if (config->restriction_count > RESTRICTIONS_MAX) return -E2BIG;
    struct view v;
    memset(&v, 0, sizeof(v));
    v.config = config;
    /* Sorted by length, which puts every folder before what is inside it. */
    for (unsigned i = 0; i < config->restriction_count; i++) {
        unsigned at = i;
        while (at > 0 && strlen(config->restrictions[v.order[at - 1]].path) > strlen(config->restrictions[i].path)) {
            v.order[at] = v.order[at - 1];
            at--;
        }
        v.order[at] = i;
    }
    /* Looked up now: the search is not something to do after fork. */
    const char *own[OWN_MAX];
    sbx_own_files(own, OWN_MAX);
    int control[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, control) != 0) return -errno;
    pid_t parent = getpid();
    pid_t supervisor = fork();
    if (supervisor < 0) {
        int error = -errno;
        close(control[0]);
        close(control[1]);
        return error;
    }
    if (supervisor == 0) {
        close(control[0]);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent) _exit(127);
        pid_t program = 0;
        int32_t result = setup(&v);
        if (!result) result = start_program(spec, &program);
        if (send(control[1], &result, sizeof(result), MSG_NOSIGNAL) != (ssize_t) sizeof(result) || result) _exit(125);
        supervise(&v, control[1], program);
    }
    close(control[1]);
    int32_t result = 0;
    ssize_t n;
    do n = recv(control[0], &result, sizeof(result), 0);
    while (n < 0 && errno == EINTR);
    if (n != (ssize_t) sizeof(result)) result = -EIO;
    if (result) {
        close(control[0]);
        waitpid(supervisor, NULL, 0);
        return result;
    }
    *pid_out = supervisor;
    *control_out = control[0];
    return 0;
}

#endif

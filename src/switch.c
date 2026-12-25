/*
 * sbx_switch: one configuration of what is protected and what is restricted,
 * handed to whichever backend this system allows.
 *
 * Copyright (C) 2026 the sandbox authors. GPL-3.0-or-later.
 */
#define _GNU_SOURCE
#include "view.h"
#include "internal.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

struct sbx_switch {
    int backend;
    pid_t pid;                 /* the program, or in the view backend its supervisor */
    int control;               /* the view's supervisor */
    struct sbx_policy *policy; /* the broker's rules while idle, holding the active ones */
    int ended;
};

/* Whether path is folder or inside it. */
static int at_or_inside(const char *path, const char *folder) {
    size_t n = strlen(folder);
    if (strcmp(folder, "/") == 0) return 1;
    return strncmp(path, folder, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

/* Whether the restrictions take path away: what the nearest one around it says. */
static int restricted_away(const struct sbx_switch_config *config, const char *path) {
    const struct sbx_restriction *nearest = NULL;
    for (size_t i = 0; i < config->restriction_count; i++) {
        const struct sbx_restriction *r = &config->restrictions[i];
        if (at_or_inside(path, r->path) && (!nearest || strlen(r->path) > strlen(nearest->path))) nearest = r;
    }
    return nearest && nearest->mode == SBX_DENY;
}

/* Everything, less what is protected and hidden; and the restrictions when asked for. */
static int broker_rules(const struct sbx_switch_config *config, int restricted, struct sbx_policy **out) {
    struct sbx_policy *policy = sbx_policy_new();
    if (!policy) return -ENOMEM;
    int error = sbx_policy_add(policy, "/", SBX_READ | SBX_WRITE);
    for (size_t i = 0; !error && restricted && i < config->restriction_count; i++) {
        error = sbx_policy_add(policy, config->restrictions[i].path, config->restrictions[i].mode);
    }
    /* Added last, so a restriction naming the same path cannot widen them. */
    for (size_t i = 0; !error && i < config->protect_count; i++) {
        /* Protecting a path must not bring it back where the restrictions hide it. */
        if (restricted && restricted_away(config, config->protect[i])) continue;
        error = sbx_policy_add(policy, config->protect[i], SBX_READ);
    }
    for (size_t i = 0; !error && i < config->hide_count; i++) {
        error = sbx_policy_add(policy, config->hide[i], SBX_DENY);
    }
    if (error) {
        sbx_policy_free(policy);
        return error;
    }
    sbx_policy_set_net(policy, SBX_NET_CONNECT | SBX_NET_LISTEN);
    *out = policy;
    return 0;
}

static int broker_spawn(struct sbx_switch *s, const struct sbx_switch_config *config,
                        const struct sbx_spawn_spec *spec) {
    if (!config->exec_helper || !config->child_library) return -EINVAL;
    struct sbx_policy *idle = NULL, *active = NULL;
    int error = broker_rules(config, 0, &idle);
    if (!error) error = broker_rules(config, 1, &active);
    if (error) {
        sbx_policy_free(idle);
        return error;
    }
    sbx_policy_set_other(idle, active);
    sbx_policy_use_other(idle, config->start_active);
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) {
        error = -errno;
        sbx_policy_free(idle);
        return error;
    }
    /* Held past the broker's end, so switching a program that has exited is harmless. */
    sbx_policy_keep(idle);
    error = sbx_broker_start(idle, pair[0]);
    if (error) {
        sbx_policy_free(idle);
        sbx_policy_free(idle);
        close(pair[0]);
        close(pair[1]);
        return error;
    }
    s->policy = idle;
    struct sbx_lockdown_options options = {
        .flags = (SBX_LOCK_CONTAIN & ~SBX_LOCK_SOCKETS) | SBX_LOCK_UNIX | SBX_LOCK_INET | SBX_LOCK_FAIL_CLOSED,
        .exec_helper = config->exec_helper,
        .child_library = config->child_library,
    };
    error = sbx_spawn_confined(spec, pair[1], &options, &s->pid);
    close(pair[1]);
    return error;
}

int sbx_switch_spawn(const struct sbx_switch_config *config, const struct sbx_spawn_spec *spec,
                     struct sbx_switch **out) {
    if (out) *out = NULL;
    if (!config || !spec || !out || (config->protect_count && !config->protect) ||
        (config->hide_count && !config->hide) || (config->restriction_count && !config->restrictions)) {
        return -EINVAL;
    }
    for (size_t i = 0; i < config->restriction_count; i++) {
        const char *path = config->restrictions[i].path;
        if (!path || path[0] != '/') return -EINVAL;
        /* Refused by both backends alike, so a configuration means the same everywhere. */
        if (access(path, F_OK) != 0) return -errno;
    }
    for (size_t i = 0; i < config->protect_count; i++) {
        if (!config->protect[i] || config->protect[i][0] != '/') return -EINVAL;
        if (access(config->protect[i], F_OK) != 0) return -errno;
    }
    int backend = config->backend;
    if (backend == SBX_SWITCH_AUTO) backend = sbx_switch_view_available() ? SBX_SWITCH_VIEW : SBX_SWITCH_BROKER;
    if (backend != SBX_SWITCH_VIEW && backend != SBX_SWITCH_BROKER) return -EINVAL;
    struct sbx_switch *s = calloc(1, sizeof(*s));
    if (!s) return -ENOMEM;
    s->backend = backend;
    s->control = -1;
    int error = backend == SBX_SWITCH_VIEW ? sbx_view_spawn(config, spec, &s->pid, &s->control)
                                           : broker_spawn(s, config, spec);
    if (error) {
        s->ended = 1;
        sbx_switch_free(s);
        return error;
    }
    *out = s;
    return 0;
}

static int ask_view(struct sbx_switch *s, const unsigned char *command, size_t length) {
    if (send(s->control, command, length, MSG_NOSIGNAL) != (ssize_t) length) return -errno;
    int32_t result = 0;
    ssize_t n;
    do n = recv(s->control, &result, sizeof(result), 0);
    while (n < 0 && errno == EINTR);
    return n == (ssize_t) sizeof(result) ? result : -EPIPE;
}

int sbx_switch_set(struct sbx_switch *s, int active) {
    if (!s) return -EINVAL;
    if (s->backend == SBX_SWITCH_BROKER) {
        sbx_policy_use_other(s->policy, active);
        return 0;
    }
    unsigned char command = active ? SBX_VIEW_ACTIVATE : SBX_VIEW_IDLE;
    return ask_view(s, &command, 1);
}

int sbx_switch_backend(const struct sbx_switch *s) { return s->backend; }

int sbx_switch_signal(struct sbx_switch *s, int signal_number) {
    if (!s || s->ended) return -ESRCH;
    if (s->backend == SBX_SWITCH_BROKER) return kill(s->pid, signal_number) == 0 ? 0 : -errno;
    unsigned char command[2] = {SBX_VIEW_SIGNAL, (unsigned char) signal_number};
    return ask_view(s, command, sizeof(command));
}

int sbx_switch_wait(struct sbx_switch *s, int *status) {
    if (!s || s->ended) return -ECHILD;
    int raw = 0;
    while (waitpid(s->pid, &raw, 0) < 0) {
        if (errno != EINTR) return -errno;
    }
    s->ended = 1;
    if (status) *status = WIFEXITED(raw) ? WEXITSTATUS(raw) : 128 + WTERMSIG(raw);
    return 0;
}

void sbx_switch_free(struct sbx_switch *s) {
    if (!s) return;
    if (!s->ended && s->pid > 0) {
        kill(s->pid, SIGKILL);
        waitpid(s->pid, NULL, 0);
    }
    if (s->control >= 0) close(s->control);
    sbx_policy_free(s->policy);
    free(s);
}

/*
 * A confined program whose restrictions can be turned on and off while it
 * runs.
 *
 * Idle: the program sees what it normally would, except that the protected
 * paths are read-only and the hidden ones are gone. Active: the restrictions
 * apply as well. Neither the program nor anything it starts can switch.
 *
 * One configuration, enforced by whichever of two backends the system allows:
 *  - SBX_SWITCH_VIEW: Linux user and mount namespaces. The kernel enforces,
 *    so files are used at full speed. Not on Android, nor where user
 *    namespaces are turned off.
 *  - SBX_SWITCH_BROKER: the seccomp filter and the broker. Works wherever
 *    sbx_spawn_confined does, and every file call costs a round trip.
 *
 * What was already open when the restrictions come on stays usable.
 *
 * Copyright (C) 2026 the sandbox authors. GPL-3.0-or-later.
 */
#ifndef SBX_SWITCH_H
#define SBX_SWITCH_H

#include "sbx.h"

#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SBX_SWITCH_AUTO 0
#define SBX_SWITCH_VIEW 1
#define SBX_SWITCH_BROKER 2

/* One restriction that applies while active. */
struct sbx_restriction {
    const char *path;  /* absolute, and there when the program starts */
    unsigned mode;     /* SBX_DENY, SBX_READ, or SBX_READ | SBX_WRITE to keep a folder inside a restricted one */
};

struct sbx_switch_config {
    const char *const *protect; /* read-only in both modes; must exist */
    size_t protect_count;
    const char *const *hide;    /* gone in both modes, such as the sockets of services that run programs */
    size_t hide_count;
    const struct sbx_restriction *restrictions;
    size_t restriction_count;
    int backend;                /* SBX_SWITCH_AUTO, or one backend and no other */
    int start_active;
    /* For the broker backend, as sbx_spawn_confined takes them; may be NULL where only the view is wanted. */
    const char *exec_helper;
    const char *child_library;
};

struct sbx_switch;

/* Whether the view backend works here. */
int sbx_switch_view_available(void);

/* Starts spec->path confined. Returns 0 once it is running, or a negative errno; nothing runs on failure. */
int sbx_switch_spawn(const struct sbx_switch_config *config, const struct sbx_spawn_spec *spec,
                     struct sbx_switch **out);

/* Turns the restrictions on (nonzero) or off. On failure the program is stopped rather than left half confined. */
int sbx_switch_set(struct sbx_switch *s, int active);

/* SBX_SWITCH_VIEW or SBX_SWITCH_BROKER. */
int sbx_switch_backend(const struct sbx_switch *s);

/* Sends a signal to the program. */
int sbx_switch_signal(struct sbx_switch *s, int signal_number);

/* Waits for the program to end; *status gets its exit status, or 128 plus the signal that ended it. */
int sbx_switch_wait(struct sbx_switch *s, int *status);

/* Stops the program if it still runs, and frees s. */
void sbx_switch_free(struct sbx_switch *s);

#ifdef __cplusplus
}
#endif

#endif

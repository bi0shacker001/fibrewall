/*
 * The view backend of sbx_switch: restrictions as mounts, in a namespace the
 * confined program cannot change. Between src/switch.c and src/view.c.
 *
 * Copyright (C) 2026 the sandbox authors. GPL-3.0-or-later.
 */
#ifndef SBX_VIEW_H
#define SBX_VIEW_H

#include "sbx_switch.h"

/* Starts the supervisor and the program under it: the supervisor's pid and the socket that commands it. */
int sbx_view_spawn(const struct sbx_switch_config *config, const struct sbx_spawn_spec *spec, pid_t *pid,
                   int *control);

/* What the control socket carries: one byte each way, the reply an int32 errno. */
#define SBX_VIEW_ACTIVATE 'a'
#define SBX_VIEW_IDLE 'i'
#define SBX_VIEW_SIGNAL 's' /* followed by one byte, the signal */

#endif

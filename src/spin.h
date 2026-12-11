/*
 * Waiting for the other side of the broker socket. Waking a sleeping thread
 * on another CPU takes longer than the request it is waking for (measured:
 * 25 us a stat across CPUs, 11 us on one), so look for a moment before
 * sleeping. Yielding between looks lets the other side run when the two
 * share a CPU.
 *
 * Copyright (C) 2026 the sandbox authors. GPL-3.0-or-later.
 */
#ifndef SBX_SPIN_H
#define SBX_SPIN_H

#include <errno.h>
#include <sched.h>
#include <sys/socket.h>
#include <time.h>

/* The broker waits for the next request of a burst; a client for its answer. */
#define SBX_BROKER_SPIN_NS 50000
#define SBX_CLIENT_SPIN_NS 30000

static inline long long sbx_spin_clock(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long) t.tv_sec * 1000000000LL + t.tv_nsec;
}

/* recvmsg, polling for up to spin_ns before it blocks. */
static inline ssize_t sbx_recv_soon(int fd, struct msghdr *message, int flags, long long spin_ns) {
    long long until = sbx_spin_clock() + spin_ns;
    do {
        ssize_t n = recvmsg(fd, message, flags | MSG_DONTWAIT);
        if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) return n;
        sched_yield();
    } while (sbx_spin_clock() < until);
    return recvmsg(fd, message, flags);
}

#endif

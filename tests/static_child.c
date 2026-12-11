/*
 * A statically linked program, run confined by sbx_test (area_exec.c). It
 * never loads libsbx_child.so, so every brokered call here is answered by
 * sbx-exec's own handler. argv[1] is a folder it may write to, argv[2] a
 * file it may not read. The exit status names the first thing that failed.
 *
 * Copyright (C) 2026 the sandbox authors. GPL-3.0-or-later.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(code, condition)                                                   \
    do {                                                                         \
        if (!(condition)) {                                                      \
            fprintf(stderr, "static child: %s (errno %d %s)\n", #condition, errno, strerror(errno)); \
            return code;                                                         \
        }                                                                        \
    } while (0)

static int succeeded(pid_t child) {
    int status = 0;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int run_shell(const char *command) {
    pid_t child = fork();
    if (child == 0) {
        execl("/bin/sh", "sh", "-c", command, (char *) NULL);
        _exit(127);
    }
    return child > 0 && succeeded(child);
}

/* With brokered sockets: its own over a path and over loopback work; one outside its folders is refused. */
static int sockets(const char *outside) {
    struct sockaddr_un local = {.sun_family = AF_UNIX};
    strcpy(local.sun_path, "own.sock");
    unlink("own.sock");
    int server = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(60, server >= 0 && bind(server, (struct sockaddr *) &local, sizeof(local)) == 0 && listen(server, 1) == 0);
    int client = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(61, client >= 0 && connect(client, (struct sockaddr *) &local, sizeof(local)) == 0);
    close(client);
    close(server);
    unlink("own.sock");

    struct sockaddr_un theirs = {.sun_family = AF_UNIX};
    snprintf(theirs.sun_path, sizeof(theirs.sun_path), "%s", outside);
    client = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(62, client >= 0 && connect(client, (struct sockaddr *) &theirs, sizeof(theirs)) < 0 && errno == EACCES);
    close(client);

    struct sockaddr_in loopback = {.sin_family = AF_INET, .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
    socklen_t length = sizeof(loopback);
    server = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(63, server >= 0 && bind(server, (struct sockaddr *) &loopback, length) == 0 && listen(server, 1) == 0);
    CHECK(64, getsockname(server, (struct sockaddr *) &loopback, &length) == 0);
    client = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(65, client >= 0 && connect(client, (struct sockaddr *) &loopback, length) == 0);
    close(client);
    close(server);
    return 0;
}

/* With the network filtered: the port a rule names is reached, another is refused. */
static int filtered_connect(const char *ports) {
    int allowed = 0, other = 0;
    CHECK(70, sscanf(ports, "%d %d", &allowed, &other) == 2);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
    to.sin_port = htons((unsigned short) allowed);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(71, client >= 0 && connect(client, (struct sockaddr *) &to, sizeof(to)) == 0);
    close(client);
    to.sin_port = htons((unsigned short) other);
    client = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(72, client >= 0 && connect(client, (struct sockaddr *) &to, sizeof(to)) < 0 && errno == EACCES);
    close(client);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) return 2;
    CHECK(10, chdir(argv[1]) == 0);
    if (argc == 4) return strcmp(argv[3], "filtered") == 0 ? filtered_connect(argv[2]) : sockets(argv[2]);
    CHECK(11, mkdir("made", 0755) == 0);
    int fd = open("made/first", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    CHECK(12, fd >= 0 && write(fd, "text\n", 5) == 5 && close(fd) == 0);
    CHECK(13, rename("made/first", "made/second") == 0);
    CHECK(14, chmod("made/second", 0600) == 0);
    CHECK(15, truncate("made/second", 4) == 0);
    CHECK(16, symlink("second", "made/link") == 0);
    CHECK(17, link("made/second", "made/hard") == 0);
    CHECK(18, chdir("made") == 0);
    char here[600];
    CHECK(19, getcwd(here, sizeof(here)) != NULL && strlen(here) > 5 && strcmp(here + strlen(here) - 5, "/made") == 0);
    struct stat st;
    CHECK(20, stat("second", &st) == 0 && st.st_size == 4);

    /* A program it starts inherits the folder and stays confined. */
    CHECK(30, run_shell("test -f second && cat link >/dev/null"));
    char command[800];
    snprintf(command, sizeof(command), "! cat %s >/dev/null 2>&1", argv[2]);
    CHECK(31, run_shell(command));
    /* A descriptor opened without O_CLOEXEC reaches it. */
    int kept = open("second", O_RDONLY);
    CHECK(32, kept >= 0 && dup2(kept, 9) == 9);
    CHECK(33, run_shell("test \"$(cat <&9)\" = text"));
    close(9);
    close(kept);
    /* A script, and a program that runs another. */
    fd = open("script.sh", O_CREAT | O_WRONLY, 0755);
    static const char script[] = "#!/bin/sh\nsh -c 'cat second >/dev/null'\n";
    CHECK(34, fd >= 0 && write(fd, script, sizeof(script) - 1) == (ssize_t) sizeof(script) - 1 && close(fd) == 0);
    CHECK(35, run_shell("./script.sh"));
    /* posix_spawn, which many runtimes use in place of fork. */
    char *spawned[] = {"sh", "-c", "test -f second", NULL};
    extern char **environ;
    pid_t child;
    CHECK(36, posix_spawn(&child, "/bin/sh", NULL, NULL, spawned, environ) == 0 && succeeded(child));

    CHECK(40, open(argv[2], O_RDONLY) < 0);
    CHECK(41, mkdir("/sbx-static-child-outside", 0755) < 0);

    CHECK(50, unlink("script.sh") == 0 && unlink("link") == 0 && unlink("hard") == 0 && unlink("second") == 0);
    CHECK(51, chdir("..") == 0 && rmdir("made") == 0);
    return 0;
}

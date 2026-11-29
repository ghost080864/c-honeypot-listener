/*
 * honeypot.c - a small multi-port TCP honeypot.
 *
 * It listens on several ports, shows a fake service banner, records who
 * connected and the first bytes they sent, then closes the connection.
 * It never executes or interprets anything it receives.
 *
 * Only run it on systems and networks you own or are authorized to monitor.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_PORTS 16
#define MAX_CHILDREN 50
#define READ_MAX 256
#define IDLE_SECS 5

static volatile sig_atomic_t running = 1;
static volatile sig_atomic_t children = 0;

static void on_stop(int sig) { (void)sig; running = 0; }

static void on_child(int sig) {
    int saved = errno;
    (void)sig;
    while (waitpid(-1, NULL, WNOHANG) > 0)
        if (children > 0) children--;
    errno = saved;
}

/* Returns the fake banner for a port. *talk_first is set to 1 if the
 * service speaks before the client (SSH, FTP, Telnet) and 0 for HTTP. */
static const char *banner_for(int port, int *talk_first) {
    *talk_first = 1;
    switch (port) {
    case 22: case 2222: return "SSH-2.0-OpenSSH_7.4\r\n";
    case 21: case 2121: return "220 FTP server ready.\r\n";
    case 23: case 2323: return "login: ";
    case 80: case 8080: case 8000:
        *talk_first = 0;
        return "HTTP/1.1 200 OK\r\nServer: Apache/2.4.29\r\nContent-Length: 0\r\n\r\n";
    default: return "";
    }
}

/* Make received bytes safe to print and store: escape anything unusual. */
static void sanitize(const unsigned char *in, ssize_t n, char *out, size_t outsz) {
    size_t o = 0;
    for (ssize_t i = 0; i < n && o + 5 < outsz; i++) {
        unsigned char c = in[i];
        if (c == '\r') o += (size_t)snprintf(out + o, outsz - o, "\\r");
        else if (c == '\n') o += (size_t)snprintf(out + o, outsz - o, "\\n");
        else if (c == '"' || c == '\\') o += (size_t)snprintf(out + o, outsz - o, "\\%c", c);
        else if (c >= 32 && c < 127) out[o++] = (char)c;
        else o += (size_t)snprintf(out + o, outsz - o, "\\x%02x", c);
    }
    out[o] = '\0';
}

static void log_event(int logfd, const struct sockaddr_in *peer, int port,
                      const unsigned char *data, ssize_t n) {
    char ts[32], ip[INET_ADDRSTRLEN], clean[4 * READ_MAX + 8], line[4 * READ_MAX + 160];
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tmv);
    inet_ntop(AF_INET, &peer->sin_addr, ip, sizeof ip);
    sanitize(data, n, clean, sizeof clean);
    int len = snprintf(line, sizeof line, "%s | %s:%u -> port %d | \"%s\"\n",
                       ts, ip, ntohs(peer->sin_port), port, clean);
    if (len > 0) {
        /* One write() on an O_APPEND file keeps lines from mixing. */
        if (write(logfd, line, (size_t)len) < 0) perror("log write");
        if (write(STDOUT_FILENO, line, (size_t)len) < 0) { /* ignore */ }
    }
}

static void handle_client(int cfd, const struct sockaddr_in *peer, int port, int logfd) {
    unsigned char buf[READ_MAX];
    ssize_t n = 0;
    int talk_first;
    const char *banner = banner_for(port, &talk_first);
    struct pollfd p = { .fd = cfd, .events = POLLIN };

    if (talk_first && *banner) {
        if (write(cfd, banner, strlen(banner)) < 0) { /* client gone */ }
    }
    if (poll(&p, 1, IDLE_SECS * 1000) > 0) {
        n = read(cfd, buf, sizeof buf);
        if (n < 0) n = 0;
    }
    if (!talk_first && n > 0 && *banner) {
        if (write(cfd, banner, strlen(banner)) < 0) { /* client gone */ }
    }
    log_event(logfd, peer, port, buf, n);
    close(cfd);
}

static int listen_on(const char *addr, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1 ||
        bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0 || listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv) {
    const char *bind_addr = "0.0.0.0", *logfile = "honeypot.log";
    int ports[MAX_PORTS], nports = 0, opt_end = 1;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-b") && i + 1 < argc) bind_addr = argv[++i];
        else if (!strcmp(argv[i], "-l") && i + 1 < argc) logfile = argv[++i];
        else if (!strcmp(argv[i], "-h")) {
            printf("Usage: %s [-b address] [-l logfile] [port ...]\n"
                   "Default ports: 2222 8080 2121 2323\n", argv[0]);
            return 0;
        } else { opt_end = i; break; }
        opt_end = i + 1;
    }
    for (int i = opt_end; i < argc && nports < MAX_PORTS; i++) {
        char *end;
        long p = strtol(argv[i], &end, 10);
        if (*end || p < 1 || p > 65535) { fprintf(stderr, "Bad port: %s\n", argv[i]); return 1; }
        ports[nports++] = (int)p;
    }
    if (nports == 0) { int d[] = {2222, 8080, 2121, 2323}; memcpy(ports, d, sizeof d); nports = 4; }

    int logfd = open(logfile, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (logfd < 0) { perror("open log"); return 1; }

    struct pollfd fds[MAX_PORTS];
    int lports[MAX_PORTS], n = 0;
    for (int i = 0; i < nports; i++) {
        int fd = listen_on(bind_addr, ports[i]);
        if (fd < 0) { fprintf(stderr, "Could not listen on %s:%d (%s)\n", bind_addr, ports[i], strerror(errno)); continue; }
        fds[n] = (struct pollfd){ .fd = fd, .events = POLLIN };
        lports[n++] = ports[i];
        printf("Listening on %s:%d\n", bind_addr, ports[i]);
    }
    if (n == 0) { fprintf(stderr, "No ports could be opened.\n"); return 1; }
    printf("Logging to %s. Press Ctrl+C to stop.\n", logfile);

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = on_child;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, NULL);

    long total = 0;
    while (running) {
        int r = poll(fds, (nfds_t)n, 1000);
        if (r < 0) { if (errno == EINTR) continue; perror("poll"); break; }
        for (int i = 0; i < n && r > 0; i++) {
            if (!(fds[i].revents & POLLIN)) continue;
            struct sockaddr_in peer;
            socklen_t pl = sizeof peer;
            int cfd = accept(fds[i].fd, (struct sockaddr *)&peer, &pl);
            if (cfd < 0) continue;
            total++;
            if (children >= MAX_CHILDREN) { close(cfd); continue; }

            sigset_t block, old;
            sigemptyset(&block);
            sigaddset(&block, SIGCHLD);
            sigprocmask(SIG_BLOCK, &block, &old);
            pid_t pid = fork();
            if (pid == 0) {
                sigprocmask(SIG_SETMASK, &old, NULL);
                for (int k = 0; k < n; k++) close(fds[k].fd);
                handle_client(cfd, &peer, lports[i], logfd);
                _exit(0);
            }
            if (pid > 0) children++;
            sigprocmask(SIG_SETMASK, &old, NULL);
            close(cfd);
        }
    }
    printf("\nStopping. %ld connection(s) handled.\n", total);
    for (int i = 0; i < n; i++) close(fds[i].fd);
    close(logfd);
    return 0;
}

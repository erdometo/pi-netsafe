/*
 * sni_splice.c — Ultra-lightweight Zero-Copy Linux splice(2) SNI & HTTP Proxy
 * - Listens on 0.0.0.0:443 (TLS SNI) and 0.0.0.0:80 (HTTP Host).
 * - Reads /opt/auto-dpi/config.json for pihole_http_port, pihole_https_port, upstream_sni_proxy.
 * - Routes local Pi-hole hosts -> 127.0.0.1:<pihole_port>; external hosts -> upstream_sni_proxy or direct via Zapret.
 * - Proper TCP half-close (SHUT_WR) + zero-copy splice(2) kernel piping.
 * Compile: gcc -O3 -s -pthread -Wall -Wextra -o /opt/auto-dpi/sni_splice sni_splice.c
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define CONFIG_PATH   "/opt/auto-dpi/config.json"
#define SPLICE_CHUNK  262144

static int  g_pihole_http  = 8088;
static int  g_pihole_https = 8443;
static char g_local_ip[64] = "";
static char g_upstream_proxy[128] = "";

struct conn_arg {
    int cfd;
    int listen_port;
};

static void detect_local_ip(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(80);
    inet_pton(AF_INET, "1.1.1.1", &dst.sin_addr);
    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) == 0) {
        struct sockaddr_in local;
        socklen_t len = sizeof(local);
        if (getsockname(s, (struct sockaddr *)&local, &len) == 0) {
            inet_ntop(AF_INET, &local.sin_addr, g_local_ip, sizeof(g_local_ip));
        }
    }
    close(s);
}

static void json_get_str(const char *buf, const char *key, char *out, size_t out_sz) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(buf, pat);
    if (!p) return;
    p = strchr(p + strlen(pat), ':');
    if (!p) return;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_sz) out[i++] = *p++;
    out[i] = '\0';
}

static int json_get_int(const char *buf, const char *key, int fallback) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(buf, pat);
    if (!p) return fallback;
    p = strchr(p + strlen(pat), ':');
    if (!p) return fallback;
    int v = atoi(p + 1);
    return v > 0 ? v : fallback;
}

static void load_config(void) {
    detect_local_ip();
    FILE *f = fopen(CONFIG_PATH, "r");
    if (!f) return;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    g_pihole_http  = json_get_int(buf, "pihole_http_port", 8088);
    g_pihole_https = json_get_int(buf, "pihole_https_port", 8443);
    json_get_str(buf, "upstream_sni_proxy", g_upstream_proxy, sizeof(g_upstream_proxy));
    char redir[64] = "";
    json_get_str(buf, "redirect_ip", redir, sizeof(redir));
    if (redir[0] && strcmp(redir, "auto") != 0) {
        snprintf(g_local_ip, sizeof(g_local_ip), "%s", redir);
    }
}

static int is_local_host(const char *h) {
    if (!h || !h[0]) return 1;
    if (g_local_ip[0] && strcasecmp(h, g_local_ip) == 0) return 1;
    static const char *locals[] = {
        "pi.hole", "pi.local", "pizero", "dietpi", "localhost",
        "127.0.0.1", "::1", NULL
    };
    for (int i = 0; locals[i]; i++) {
        if (strcasecmp(h, locals[i]) == 0) return 1;
    }
    size_t len = strlen(h);
    if (len > 6 && strcasecmp(h + len - 6, ".local") == 0) return 1;
    if (len > 4 && strcasecmp(h + len - 4, ".lan") == 0) return 1;
    if (len > 7 && strcasecmp(h + len - 7, ".ts.net") == 0) return 1;
    return 0;
}

static int parse_tls_sni(const uint8_t *buf, size_t len, char *out, size_t out_sz) {
    if (len < 43 || buf[0] != 0x16 || buf[5] != 0x01) return 0;
    size_t pos = 43;
    if (pos >= len) return 0;
    size_t sid_len = buf[pos];
    pos += 1 + sid_len;
    if (pos + 2 > len) return 0;
    size_t cs_len = ((size_t)buf[pos] << 8) | buf[pos + 1];
    pos += 2 + cs_len;
    if (pos + 1 > len) return 0;
    size_t comp_len = buf[pos];
    pos += 1 + comp_len;
    if (pos + 2 > len) return 0;
    size_t ext_len = ((size_t)buf[pos] << 8) | buf[pos + 1];
    pos += 2;
    size_t ext_end = pos + ext_len;
    if (ext_end > len) ext_end = len;

    while (pos + 4 <= ext_end) {
        uint16_t etype = (uint16_t)((buf[pos] << 8) | buf[pos + 1]);
        uint16_t elen  = (uint16_t)((buf[pos + 2] << 8) | buf[pos + 3]);
        pos += 4;
        if (pos + elen > ext_end) break;
        if (etype == 0x0000 && elen >= 5) {
            size_t p = pos + 2;
            uint8_t ntype  = buf[p];
            uint16_t nlen  = (uint16_t)((buf[p + 1] << 8) | buf[p + 2]);
            if (ntype == 0 && p + 3 + nlen <= pos + elen && nlen < out_sz) {
                memcpy(out, buf + p + 3, nlen);
                out[nlen] = '\0';
                for (size_t i = 0; i < nlen; i++) out[i] = (char)tolower((unsigned char)out[i]);
                return 1;
            }
        }
        pos += elen;
    }
    return 0;
}

static int parse_http_host(const uint8_t *buf, size_t len, char *out, size_t out_sz) {
    const char *p = (const char *)buf;
    const char *end = p + len;
    while (p < end) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        size_t l = eol ? (size_t)(eol - p) : (size_t)(end - p);
        if (l > 5 && strncasecmp(p, "Host:", 5) == 0) {
            const char *v = p + 5;
            while (v < p + l && (*v == ' ' || *v == '\t')) v++;
            size_t n = 0;
            while (v + n < p + l && v[n] != '\r' && v[n] != '\n' && v[n] != ':' && v[n] != ' ' && n + 1 < out_sz) {
                out[n] = (char)tolower((unsigned char)v[n]);
                n++;
            }
            out[n] = '\0';
            return n > 0;
        }
        if (!eol) break;
        p = eol + 1;
    }
    return 0;
}

static int connect_upstream(const char *host, int port) {
    struct addrinfo hints, *res = NULL, *rp;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);

    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) return -1;
    in_addr_t local_addr = g_local_ip[0] ? inet_addr(g_local_ip) : INADDR_NONE;
    int ufd = -1;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        struct sockaddr_in *sin = (struct sockaddr_in *)rp->ai_addr;
        if (strcmp(host, "127.0.0.1") != 0 &&
            (sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK) ||
             (local_addr != INADDR_NONE && sin->sin_addr.s_addr == local_addr))) {
            continue;
        }
        ufd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (ufd < 0) continue;
        struct timeval tv = {5, 0};
        setsockopt(ufd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        int one = 1;
        setsockopt(ufd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (connect(ufd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(ufd);
        ufd = -1;
    }
    freeaddrinfo(res);
    return ufd;
}

static ssize_t splice_once(int fd_in, int fd_out, int pfd[2]) {
    ssize_t n = splice(fd_in, NULL, pfd[1], NULL, SPLICE_CHUNK, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
    if (n <= 0) return n;
    ssize_t sent = 0;
    while (sent < n) {
        ssize_t w = splice(pfd[0], NULL, fd_out, NULL, (size_t)(n - sent), SPLICE_F_MOVE);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        sent += w;
    }
    return sent;
}

static void *handle_client(void *arg) {
    struct conn_arg *ca = (struct conn_arg *)arg;
    int cfd = ca->cfd;
    int lport = ca->listen_port;
    free(ca);

    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct timeval tv = {5, 0};
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t peek[2048];
    ssize_t plen = recv(cfd, peek, sizeof(peek), MSG_PEEK);
    if (plen <= 0) { close(cfd); return NULL; }

    char host[256] = {0};
    if (lport == 443) parse_tls_sni(peek, (size_t)plen, host, sizeof(host));
    else parse_http_host(peek, (size_t)plen, host, sizeof(host));

    int ufd = -1;
    if (is_local_host(host)) {
        ufd = connect_upstream("127.0.0.1", lport == 443 ? g_pihole_https : g_pihole_http);
    } else if (g_upstream_proxy[0]) {
        ufd = connect_upstream(g_upstream_proxy, lport);
    } else {
        ufd = connect_upstream(host, lport);
    }
    if (ufd < 0) { close(cfd); return NULL; }

    struct timeval tv0 = {0, 0};
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv0, sizeof(tv0));
    setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv0, sizeof(tv0));

    int p_c2u[2], p_u2c[2];
    if (pipe2(p_c2u, O_NONBLOCK) < 0) { close(ufd); close(cfd); return NULL; }
    if (pipe2(p_u2c, O_NONBLOCK) < 0) { close(p_c2u[0]); close(p_c2u[1]); close(ufd); close(cfd); return NULL; }
    fcntl(p_c2u[0], F_SETPIPE_SZ, SPLICE_CHUNK);
    fcntl(p_u2c[0], F_SETPIPE_SZ, SPLICE_CHUNK);

    int c_eof = 0, u_eof = 0;
    struct pollfd pfds[2];
    while (!(c_eof && u_eof)) {
        pfds[0].fd = c_eof ? -1 : cfd; pfds[0].events = POLLIN;
        pfds[1].fd = u_eof ? -1 : ufd; pfds[1].events = POLLIN;
        int r = poll(pfds, 2, 120000);
        if (r <= 0) break;

        if (!c_eof && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t s = splice_once(cfd, ufd, p_c2u);
            if (s == 0 || (s < 0 && errno != EAGAIN && errno != EINTR)) {
                c_eof = 1;
                shutdown(ufd, SHUT_WR);
            }
        }
        if (!u_eof && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t s = splice_once(ufd, cfd, p_u2c);
            if (s == 0 || (s < 0 && errno != EAGAIN && errno != EINTR)) {
                u_eof = 1;
                shutdown(cfd, SHUT_WR);
            }
        }
    }

    close(p_c2u[0]); close(p_c2u[1]);
    close(p_u2c[0]); close(p_u2c[1]);
    close(ufd);
    close(cfd);
    return NULL;
}

static int make_listener(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 128) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    load_config();
    int fd80 = make_listener(80);
    int fd443 = make_listener(443);
    if (fd80 < 0 || fd443 < 0) {
        perror("bind/listen 80 or 443");
        return 1;
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 131072);

    struct pollfd lfds[2];
    lfds[0].fd = fd80;  lfds[0].events = POLLIN;
    lfds[1].fd = fd443; lfds[1].events = POLLIN;
    int ports[2] = {80, 443};

    fprintf(stderr, "sni_splice ready (:80/:443, local=%s, pihole=%d/%d, upstream=%s)\n",
            g_local_ip[0] ? g_local_ip : "auto", g_pihole_http, g_pihole_https,
            g_upstream_proxy[0] ? g_upstream_proxy : "direct-zapret");
    while (1) {
        if (poll(lfds, 2, -1) <= 0) continue;
        for (int i = 0; i < 2; i++) {
            if (lfds[i].revents & POLLIN) {
                int cfd = accept(lfds[i].fd, NULL, NULL);
                if (cfd < 0) continue;
                struct conn_arg *ca = malloc(sizeof(*ca));
                if (!ca) { close(cfd); continue; }
                ca->cfd = cfd;
                ca->listen_port = ports[i];
                pthread_t tid;
                if (pthread_create(&tid, &attr, handle_client, ca) != 0) {
                    free(ca);
                    close(cfd);
                }
            }
        }
    }
    return 0;
}

/*
 * pfwatch - real-time PF log analyzer and alerter
 *
 * Reads from /dev/pflog (BPF on pflog0), parses log entries,
 * aggregates, detects scans/floods, and prints plain-text output.
 *
 * No dependencies beyond OpenBSD base.
 * Uses pledge(2) and unveil(2).
 *
 * Build:  cc -O2 -Wall -Wextra -o pfwatch pfwatch.c
 * Run:    doas pfwatch [-i iface] [-a block|pass] [-p proto] [-s secs] [-c] [-q]
 *
 * License: ISC
 */

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <net/bpf.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/pfvar.h>
#include <net/if_pflog.h>

#include <arpa/inet.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* tunables                                                             */
/* ------------------------------------------------------------------ */

#define PFWATCH_VERSION     "1.0.0"

#define BPF_BUFSIZE         65536
#define TRACK_MAX           4096    /* max src IPs tracked              */
#define SCAN_THRESH         8       /* distinct dst ports in window     */
#define FLOOD_THRESH        64      /* packets from one src in window   */
#define WINDOW_SECS         5       /* detection window (seconds)       */
#define SUPPRESS_SECS       30      /* re-alert suppression (seconds)   */
#define SUMMARY_DEFAULT     0       /* 0 = live stream, >0 = interval   */

/* ANSI colours (only used with -c) */
#define COL_RED     "\033[31m"
#define COL_YEL     "\033[33m"
#define COL_GRN     "\033[32m"
#define COL_CYN     "\033[36m"
#define COL_RST     "\033[0m"

/* ------------------------------------------------------------------ */
/* data types                                                           */
/* ------------------------------------------------------------------ */

struct src_track {
    struct in6_addr addr;
    int             af;
    uint16_t        ports[64];      /* circular buffer of dst ports     */
    int             port_idx;
    int             port_count;
    unsigned long   pkt_count;
    time_t          window_start;
    time_t          last_alert;
    int             alerted_scan;
    int             alerted_flood;
};

struct stats {
    unsigned long   total;
    unsigned long   blocked;
    unsigned long   passed;
    unsigned long   tcp;
    unsigned long   udp;
    unsigned long   icmp;
    unsigned long   other;
    unsigned long   alerts;
};

/* ------------------------------------------------------------------ */
/* globals                                                              */
/* ------------------------------------------------------------------ */

static volatile sig_atomic_t g_stop    = 0;
static volatile sig_atomic_t g_alarm   = 0;

static struct src_track  g_tracks[TRACK_MAX];
static int               g_track_count = 0;

static struct stats      g_stats;

/* cli options */
static const char       *g_filter_iface = NULL;
static int               g_filter_action = -1;   /* -1=all, PF_PASS, PF_DROP */
static int               g_filter_proto  = -1;   /* -1=all, IPPROTO_* */
static int               g_color         = 0;
static int               g_quiet         = 0;    /* suppress per-packet lines */
static int               g_summary_secs  = SUMMARY_DEFAULT;

/* ------------------------------------------------------------------ */
/* helpers                                                              */
/* ------------------------------------------------------------------ */

static void
handle_sigint(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void
handle_sigalrm(int sig)
{
    (void)sig;
    g_alarm = 1;
}

static void
color_print(const char *col, const char *fmt, ...)
{
    va_list ap;
    if (g_color && col)
        fputs(col, stdout);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    if (g_color && col)
        fputs(COL_RST, stdout);
    fflush(stdout);
}

static const char *
proto_name(uint8_t proto)
{
    switch (proto) {
    case IPPROTO_TCP:   return "tcp";
    case IPPROTO_UDP:   return "udp";
    case IPPROTO_ICMP:  return "icmp";
    case IPPROTO_ICMPV6:return "icmp6";
    default:            return "other";
    }
}

static const char *
action_name(uint8_t action)
{
    switch (action) {
    case PF_PASS:   return "pass";
    case PF_DROP:   return "block";
    default:        return "?";
    }
}

static void
addr_str(int af, const struct in6_addr *a, char *buf, size_t len)
{
    if (af == AF_INET) {
        struct in_addr v4;
        memcpy(&v4, &a->s6_addr[12], 4);
        inet_ntop(AF_INET, &v4, buf, len);
    } else {
        inet_ntop(AF_INET6, a, buf, len);
    }
}

/* ------------------------------------------------------------------ */
/* source tracking                                                      */
/* ------------------------------------------------------------------ */

static struct src_track *
find_or_alloc_track(int af, const struct in6_addr *addr)
{
    int i;
    for (i = 0; i < g_track_count; i++) {
        if (g_tracks[i].af == af &&
            memcmp(&g_tracks[i].addr, addr, sizeof(*addr)) == 0)
            return &g_tracks[i];
    }
    if (g_track_count >= TRACK_MAX) {
        /* evict oldest entry (slot 0), shift left */
        memmove(&g_tracks[0], &g_tracks[1],
                sizeof(struct src_track) * (TRACK_MAX - 1));
        g_track_count = TRACK_MAX - 1;
    }
    i = g_track_count++;
    memset(&g_tracks[i], 0, sizeof(g_tracks[i]));
    g_tracks[i].af   = af;
    g_tracks[i].addr = *addr;
    g_tracks[i].window_start = time(NULL);
    return &g_tracks[i];
}

/*
 * Returns 1 if this port was not seen before in the current window.
 */
static int
track_new_port(struct src_track *t, uint16_t dport)
{
    int i;
    for (i = 0; i < t->port_count && i < 64; i++) {
        if (t->ports[(t->port_idx - 1 - i + 64) % 64] == dport)
            return 0;
    }
    t->ports[t->port_idx % 64] = dport;
    t->port_idx = (t->port_idx + 1) % 64;
    if (t->port_count < 64)
        t->port_count++;
    return 1;
}

static void
reset_track_window(struct src_track *t)
{
    t->pkt_count    = 0;
    t->port_count   = 0;
    t->port_idx     = 0;
    t->alerted_scan = 0;
    t->alerted_flood= 0;
    t->window_start = time(NULL);
}

/* ------------------------------------------------------------------ */
/* alert logic                                                          */
/* ------------------------------------------------------------------ */

static void
check_alerts(struct src_track *t, uint16_t dport, int af)
{
    time_t now = time(NULL);
    char src[INET6_ADDRSTRLEN];

    addr_str(af, &t->addr, src, sizeof(src));

    /* reset window if expired */
    if (now - t->window_start > WINDOW_SECS)
        reset_track_window(t);

    t->pkt_count++;
    track_new_port(t, dport);

    /* port scan detection */
    if (!t->alerted_scan && t->port_count >= SCAN_THRESH) {
        if (now - t->last_alert > SUPPRESS_SECS) {
            t->alerted_scan = 1;
            t->last_alert   = now;
            g_stats.alerts++;
            color_print(COL_RED,
                "[ALERT] port scan: %s -> %d distinct ports in %ds\n",
                src, t->port_count, WINDOW_SECS);
        }
    }

    /* flood detection */
    if (!t->alerted_flood && t->pkt_count >= FLOOD_THRESH) {
        if (now - t->last_alert > SUPPRESS_SECS) {
            t->alerted_flood = 1;
            t->last_alert    = now;
            g_stats.alerts++;
            color_print(COL_RED,
                "[ALERT] flood: %s -> %lu pkts in %ds\n",
                src, t->pkt_count, WINDOW_SECS);
        }
    }
}

/* ------------------------------------------------------------------ */
/* summary                                                              */
/* ------------------------------------------------------------------ */

static void
print_summary(void)
{
    color_print(COL_CYN,
        "\n--- pfwatch summary ---\n"
        "  packets : %lu\n"
        "  blocked : %lu\n"
        "  passed  : %lu\n"
        "  tcp     : %lu  udp: %lu  icmp: %lu  other: %lu\n"
        "  alerts  : %lu\n"
        "-----------------------\n\n",
        g_stats.total,
        g_stats.blocked,
        g_stats.passed,
        g_stats.tcp, g_stats.udp, g_stats.icmp, g_stats.other,
        g_stats.alerts);
}

/* ------------------------------------------------------------------ */
/* packet processing                                                    */
/* ------------------------------------------------------------------ */

static void
process_packet(const uint8_t *pkt, u_int caplen)
{
    struct pfloghdr     lh;
    struct in6_addr     saddr6, daddr6;
    char                src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    char                tstr[16];
    uint8_t             proto = 0;
    uint16_t            sport = 0, dport = 0;
    int                 af;
    time_t              now;
    struct tm          *tm;

    if (caplen < sizeof(lh))
        return;

    memcpy(&lh, pkt, sizeof(lh));

    if (lh.length < sizeof(lh))
        return;

    /* apply filters */
    if (g_filter_iface &&
        strncmp(lh.ifname, g_filter_iface, IFNAMSIZ) != 0)
        return;

    if (g_filter_action != -1 && lh.action != (uint8_t)g_filter_action)
        return;

    af = lh.af;
    memset(&saddr6, 0, sizeof(saddr6));
    memset(&daddr6, 0, sizeof(daddr6));

    /* parse IP layer */
    const uint8_t *ip = pkt + lh.length;
    u_int ip_len = caplen - lh.length;

    if (af == AF_INET && ip_len >= sizeof(struct ip)) {
        const struct ip *ip4 = (const struct ip *)ip;
        proto = ip4->ip_p;
        /* store as v4-mapped */
        memset(&saddr6.s6_addr[10], 0xff, 2);
        memcpy(&saddr6.s6_addr[12], &ip4->ip_src, 4);
        memset(&daddr6.s6_addr[10], 0xff, 2);
        memcpy(&daddr6.s6_addr[12], &ip4->ip_dst, 4);
        u_int hlen = (ip4->ip_hl & 0x0f) * 4;
        if (ip_len > hlen) {
            const uint8_t *l4 = ip + hlen;
            u_int l4len = ip_len - hlen;
            if (proto == IPPROTO_TCP && l4len >= 4) {
                sport = ntohs(*(const uint16_t *)l4);
                dport = ntohs(*(const uint16_t *)(l4 + 2));
            } else if (proto == IPPROTO_UDP && l4len >= 4) {
                sport = ntohs(*(const uint16_t *)l4);
                dport = ntohs(*(const uint16_t *)(l4 + 2));
            }
        }
    } else if (af == AF_INET6 && ip_len >= sizeof(struct ip6_hdr)) {
        const struct ip6_hdr *ip6 = (const struct ip6_hdr *)ip;
        proto = ip6->ip6_nxt;
        memcpy(&saddr6, &ip6->ip6_src, sizeof(saddr6));
        memcpy(&daddr6, &ip6->ip6_dst, sizeof(daddr6));
        u_int hlen = sizeof(struct ip6_hdr);
        if (ip_len > hlen) {
            const uint8_t *l4 = ip + hlen;
            u_int l4len = ip_len - hlen;
            if ((proto == IPPROTO_TCP || proto == IPPROTO_UDP) && l4len >= 4) {
                sport = ntohs(*(const uint16_t *)l4);
                dport = ntohs(*(const uint16_t *)(l4 + 2));
            }
        }
    } else {
        return;
    }

    if (g_filter_proto != -1 && proto != (uint8_t)g_filter_proto)
        return;

    /* update stats */
    g_stats.total++;
    if (lh.action == PF_PASS)   g_stats.passed++;
    else                        g_stats.blocked++;
    switch (proto) {
    case IPPROTO_TCP:   g_stats.tcp++;   break;
    case IPPROTO_UDP:   g_stats.udp++;   break;
    case IPPROTO_ICMP:
    case IPPROTO_ICMPV6: g_stats.icmp++; break;
    default:            g_stats.other++; break;
    }

    /* format addresses */
    addr_str(af, &saddr6, src, sizeof(src));
    addr_str(af, &daddr6, dst, sizeof(dst));

    /* timestamp */
    now = time(NULL);
    tm  = localtime(&now);
    strftime(tstr, sizeof(tstr), "%H:%M:%S", tm);

    /* print if not in summary-only mode */
    if (!g_quiet && g_summary_secs == 0) {
        char srcport[INET6_ADDRSTRLEN + 8];
        char dstport[INET6_ADDRSTRLEN + 8];
        if (sport)
            snprintf(srcport, sizeof(srcport), "%s:%-5u", src, sport);
        else
            snprintf(srcport, sizeof(srcport), "%s", src);
        if (dport)
            snprintf(dstport, sizeof(dstport), "%s:%-5u", dst, dport);
        else
            snprintf(dstport, sizeof(dstport), "%s", dst);

        const char *col = (lh.action == PF_PASS) ? COL_GRN : COL_YEL;
        color_print(col,
            "%-8s %-4s %-8s %-6s %-26s %-26s %s\n",
            tstr,
            lh.action == PF_PASS ? "pass" : "block",
            lh.ifname,
            proto_name(proto),
            srcport, dstport,
            action_name(lh.action));
    }

    /* only track blocked packets for alerting */
    if (lh.action != PF_PASS && dport > 0) {
        struct src_track *t = find_or_alloc_track(af, &saddr6);
        check_alerts(t, dport, af);
    }
}

/* ------------------------------------------------------------------ */
/* BPF setup                                                            */
/* ------------------------------------------------------------------ */

static int
open_pflog(const char *dev)
{
    int fd;
    unsigned int bufsize = BPF_BUFSIZE;
    struct ifreq ifr;

    if ((fd = open(dev, O_RDONLY)) == -1)
        err(1, "open %s", dev);

    if (ioctl(fd, BIOCSBLEN, &bufsize) == -1)
        err(1, "BIOCSBLEN");

    if (ioctl(fd, BIOCIMMEDIATE, &bufsize) == -1)
        err(1, "BIOCIMMEDIATE");

    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, "pflog0", sizeof(ifr.ifr_name));
    if (ioctl(fd, BIOCSETIF, &ifr) == -1)
        err(1, "BIOCSETIF pflog0 (is pflog0 up? try: ifconfig pflog0 up)");

    /* no BPF filter: we want everything, filter in userspace */

    return fd;
}

/* ------------------------------------------------------------------ */
/* usage / main                                                         */
/* ------------------------------------------------------------------ */

static void __dead
usage(void)
{
    fprintf(stderr,
        "usage: pfwatch [-c] [-q] [-i iface] [-a block|pass] "
        "[-p tcp|udp|icmp] [-s secs]\n"
        "  -c         enable ANSI colour output\n"
        "  -q         suppress per-packet lines (alerts + summary only)\n"
        "  -i iface   only show packets on this interface (e.g. em0)\n"
        "  -a action  only show 'block' or 'pass' packets\n"
        "  -p proto   only show tcp, udp, or icmp packets\n"
        "  -s secs    print summary every N seconds (0 = live stream)\n"
        "\n"
        "pfwatch " PFWATCH_VERSION " -- requires doas/root and pflog0 up\n");
    exit(1);
}

int
main(int argc, char *argv[])
{
    int       ch, bfd;
    uint8_t  *buf;
    ssize_t   n;

    while ((ch = getopt(argc, argv, "a:ci:p:qs:")) != -1) {
        switch (ch) {
        case 'a':
            if (strcmp(optarg, "block") == 0)
                g_filter_action = PF_DROP;
            else if (strcmp(optarg, "pass") == 0)
                g_filter_action = PF_PASS;
            else
                errx(1, "unknown action: %s (use block or pass)", optarg);
            break;
        case 'c':
            g_color = 1;
            break;
        case 'i':
            g_filter_iface = optarg;
            break;
        case 'p':
            if (strcmp(optarg, "tcp") == 0)
                g_filter_proto = IPPROTO_TCP;
            else if (strcmp(optarg, "udp") == 0)
                g_filter_proto = IPPROTO_UDP;
            else if (strcmp(optarg, "icmp") == 0)
                g_filter_proto = IPPROTO_ICMP;
            else
                errx(1, "unknown proto: %s (use tcp, udp, icmp)", optarg);
            break;
        case 'q':
            g_quiet = 1;
            break;
        case 's':
            g_summary_secs = atoi(optarg);
            if (g_summary_secs < 0)
                errx(1, "-s requires a non-negative integer");
            break;
        default:
            usage();
        }
    }

    /* open BPF *before* pledge so we keep the fd */
    bfd = open_pflog("/dev/bpf");

    /* drop to minimal privileges */
    if (unveil("/dev/bpf", "r") == -1)
        err(1, "unveil");
    if (unveil(NULL, NULL) == -1)
        err(1, "unveil");

    if (pledge("stdio", NULL) == -1)
        err(1, "pledge");

    if ((buf = malloc(BPF_BUFSIZE)) == NULL)
        err(1, "malloc");

    signal(SIGINT,  handle_sigint);
    signal(SIGTERM, handle_sigint);
    if (g_summary_secs > 0) {
        signal(SIGALRM, handle_sigalrm);
        alarm((unsigned int)g_summary_secs);
    }

    /* print header */
    if (!g_quiet && g_summary_secs == 0) {
        color_print(COL_CYN,
            "%-8s %-4s %-8s %-6s %-26s %-26s %s\n",
            "TIME", "ACT", "IF", "PROTO", "SRC", "DST", "RULE");
        color_print(COL_CYN,
            "%-8s %-4s %-8s %-6s %-26s %-26s %s\n",
            "--------", "----", "--------", "------",
            "--------------------------",
            "--------------------------", "-----");
    }

    /* main read loop */
    while (!g_stop) {
        if (g_alarm) {
            g_alarm = 0;
            print_summary();
            memset(&g_stats, 0, sizeof(g_stats));
            alarm((unsigned int)g_summary_secs);
        }

        n = read(bfd, buf, BPF_BUFSIZE);
        if (n == -1) {
            if (errno == EINTR)
                continue;
            err(1, "read bpf");
        }
        if (n == 0)
            continue;

        /* walk BPF buffer: may contain multiple packets */
        uint8_t *p   = buf;
        uint8_t *end = buf + n;
        while (p < end) {
            struct bpf_hdr *bh = (struct bpf_hdr *)p;
            if (p + sizeof(*bh) > end)
                break;
            if (p + bh->bh_hdrlen + bh->bh_caplen > end)
                break;
            process_packet(p + bh->bh_hdrlen, bh->bh_caplen);
            p += BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen);
        }
    }

    print_summary();
    free(buf);
    close(bfd);
    return 0;
}

// One unprivileged process owns the native utun descriptor and libopenconnect.
// SSO remains inside OpenConnect and the user's browser. Never log its arguments.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <netdb.h>
#include <openconnect.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <unistd.h>

#define HOST "gucsasa1.cent.gla.ac.uk"
#define GW4 "130.209.15.122"

struct callbacks {
    unsigned (*uplink)(void);
    int (*browser)(const char *);
    int (*adapter)(const char *, int);
    void (*event)(const char *);
    void (*control)(int);
    void (*traffic)(uint64_t, uint64_t);
};

struct session {
    struct openconnect_info *vpn;
    const struct callbacks *cb;
    const char *group;
    bool selected;
    int forms;
    struct in_addr assigned;
    int mtu;
    int cmd;
};

static int choose(void *ctx, struct oc_auth_form *form) {
    struct session *s = ctx;
    if (++s->forms > 5)
        return OC_FORM_RESULT_ERR;
    struct oc_form_opt_select *groups = form->authgroup_opt;
    if (groups) {
        bool found = false;
        for (int i = 0; i < groups->nr_choices; ++i) {
            struct oc_choice *c = groups->choices[i];
            if (c->name && (!strcmp(c->name, s->group) ||
                            (c->label && !strcmp(c->label, s->group)))) {
                found = !openconnect_set_option_value(&groups->form, c->name);
                break;
            }
        }
        if (!found) {
            s->cb->event("group-error");
            return OC_FORM_RESULT_ERR;
        }
        if (!s->selected) {
            s->selected = true;
            s->cb->event("group-selected");
            return OC_FORM_RESULT_NEWGROUP;
        }
    }
    for (struct oc_form_opt *opt = form->opts; opt; opt = opt->next) {
        if (opt->flags & OC_FORM_OPT_IGNORE)
            continue;
        if (opt->type == OC_FORM_OPT_TEXT || opt->type == OC_FORM_OPT_PASSWORD ||
            (opt->type == OC_FORM_OPT_SELECT && opt != (void *)groups)) {
            s->cb->event(opt->type == OC_FORM_OPT_TEXT ? "text-form" :
                         opt->type == OC_FORM_OPT_PASSWORD ? "password-form" : "select-form");
            return OC_FORM_RESULT_CANCELLED;
        }
    }
    return OC_FORM_RESULT_OK;
}

static int external_browser(struct openconnect_info *vpn, const char *url, void *ctx) {
    (void)vpn;
    struct session *s = ctx;
    return s->cb->browser(url);
}

// Resolve the gateway before fake-IP DNS is available. Keep its original
// hostname for TLS verification and SNI, including during reconnection.
static int resolve(void *ctx, const char *name, const char *service,
                   const struct addrinfo *hints, struct addrinfo **out) {
    (void)ctx;
    if (!name || (strcasecmp(name, HOST) && strcmp(name, GW4)))
        return EAI_NONAME;
    struct addrinfo local = {0};
    if (hints) local = *hints;
    local.ai_flags |= AI_NUMERICHOST;
    local.ai_family = AF_INET;
    return getaddrinfo(GW4, service, &local, out);
}

static void cancel(struct session *s) {
    const char stop = OC_CMD_CANCEL;
    if (s->cmd >= 0) (void)write(s->cmd, &stop, 1);
}

// Only the gateway's sockets bypass Clash. No system-wide host route.
static void protect(void *ctx, int fd) {
    struct session *s = ctx;
    unsigned index = s->cb->uplink();
    if (!index || setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index)) < 0) {
        // The libopenconnect protect callback has no error return. Make its
        // pending connect() fail locally rather than letting it use Clash.
        // Preserve fd ownership, so the library can close it and retry.
        int sink = open("/dev/null", O_RDWR | O_CLOEXEC);
        int failed = sink < 0 || dup2(sink, fd) < 0;
        if (sink >= 0) close(sink);
        if (failed) {
            close(fd);
            cancel(s);
        }
        s->cb->event(s->mtu ? "reconnecting" : "uplink-error");
    }
}

static void traffic(void *ctx, const struct oc_stats *stats) {
    ((struct session *)ctx)->cb->traffic(stats->tx_bytes, stats->rx_bytes);
}

static int reject_cert(void *ctx, const char *reason) {
    (void)reason;
    ((struct session *)ctx)->cb->event("certificate-error");
    return -1;
}

// Only emit constant status codes, never format server-controlled messages.
static void progress(void *ctx, int level, const char *fmt, ...) {
    (void)level;
    struct session *s = ctx;
    if (strstr(fmt, "XML POST enabled")) s->cb->event("xml");
    else if (strstr(fmt, "No SSO handler")) s->cb->event("no-sso");
    else if (strstr(fmt, "Established DTLS")) s->cb->event("dtls");
    else if (strstr(fmt, "using HTTPS instead")) s->cb->event("tls");
    else if (strstr(fmt, "Connected to HTTPS")) s->cb->event("https");
    else if (strstr(fmt, "CSTP Dead Peer Detection") ||
             strstr(fmt, "remaining timeout")) s->cb->event("reconnecting");
    else if (strstr(fmt, "Cookie is no longer valid")) s->cb->event("expired");
    else if (strstr(fmt, "Failed to write incoming packet")) s->cb->event("write-error");
    else if (strstr(fmt, "Failed to connect to")) s->cb->event("unreachable");
    else if (strstr(fmt, "Failed to open HTTPS")) s->cb->event("https-error");
}

static int parameters(struct session *s, struct in_addr *addr, int *mtu) {
    const struct oc_ip_info *info = NULL;
    if (openconnect_get_ip_info(s->vpn, &info, NULL, NULL) || !info || !info->addr ||
        inet_pton(AF_INET, info->addr, addr) != 1 ||
        info->mtu < 576 || info->mtu > 9000)
        return -1;
    *mtu = info->mtu;
    return 0;
}

static void reconnected(void *ctx) {
    struct session *s = ctx;
    struct in_addr addr;
    int mtu;
    if (parameters(s, &addr, &mtu) || addr.s_addr != s->assigned.s_addr ||
        mtu < s->mtu) {
        s->cb->event("address-changed");
        cancel(s);
    } else {
        s->cb->event("reconnected");
    }
}

static int run(struct session *s, bool no_dtls) {
    struct openconnect_info *v = s->vpn;
    if (openconnect_set_protocol(v, "anyconnect") ||
        openconnect_parse_url(v, "https://" HOST "/") ||
        openconnect_set_cafile(v, "/etc/ssl/cert.pem") ||
        openconnect_disable_ipv6(v) || (no_dtls && openconnect_disable_dtls(v)))
        return 1;
    openconnect_set_xmlpost(v, 1);
    openconnect_set_loglevel(v, PRG_INFO);
    openconnect_set_dpd(v, 30);
    openconnect_set_external_browser_callback(v, external_browser);
    openconnect_set_protect_socket_handler(v, protect);
    openconnect_override_getaddrinfo(v, resolve);
    openconnect_set_reconnected_handler(v, reconnected);
    openconnect_set_stats_handler(v, traffic);
    s->cmd = openconnect_setup_cmd_pipe(v);
    if (s->cmd < 0) return 1;
    s->cb->control(s->cmd);
    if (openconnect_obtain_cookie(v)) return 2;
    s->cb->event("authenticated");
    if (openconnect_make_cstp_connection(v)) return 3;
    if (parameters(s, &s->assigned, &s->mtu)) return 4;
    char addr[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &s->assigned, addr, sizeof(addr))) return 4;
    int fd = s->cb->adapter(addr, s->mtu);
    if (fd < 0) return 5;
    char dev[IFNAMSIZ] = {0};
    socklen_t len = sizeof(dev);
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, dev, &len) ||
        strncmp(dev, "utun88", sizeof(dev))) {
        close(fd);
        return 5;
    }
    if (openconnect_setup_tun_fd(v, fd)) {
        close(fd);
        return 5;
    }
    if (!no_dtls && openconnect_setup_dtls(v, 60)) s->cb->event("tls");
    s->cb->event("ready");
    int ret;
    do {
        ret = openconnect_mainloop(v, 300, 5);
        // OC_CMD_PAUSE retains the assigned interface and authenticated
        // session. Re-enter on TLS so failed DTLS cannot stall the retry.
        if (!ret) {
            s->cb->event("reconnecting");
            if (openconnect_disable_dtls(v)) {
                ret = -EIO;
                break;
            }
        }
    } while (!ret);
    // For a caller-supplied FD with no vpnc script libopenconnect leaves
    // ownership with the caller. Closing it removes only this scoped route.
    close(fd);
    return ret == -EINTR ? 0 : 6;
}

int uofg_connect(const struct callbacks *cb, int off_campus, int no_dtls) {
    if (geteuid() == 0 || openconnect_init_ssl()) return 1;
    struct session s = {.cb = cb, .cmd = -1,
        .group = off_campus ? "Off_Campus_Use" : "Campus_Use"};
    s.vpn = openconnect_vpninfo_new("AnyConnect-compatible OpenConnect VPN Agent", reject_cert, NULL, choose, progress, &s);
    if (!s.vpn) return 1;
    int result = run(&s, no_dtls);
    cb->control(-1);
    openconnect_vpninfo_free(s.vpn);
    return result;
}

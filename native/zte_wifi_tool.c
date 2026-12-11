#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    char buf[512];
    int used_len;
    int total_len;
} mtk_priv_cmd;

static volatile sig_atomic_t g_running = 1;

static void on_sig(int sig) {
    (void)sig;
    g_running = 0;
}

static uint64_t now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
}

static int send_mtk_priv(const char *ifname, const char *cmd_str, char *out_buf, size_t out_sz) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -errno;
    mtk_priv_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    snprintf(cmd.buf, sizeof(cmd.buf), "%s", cmd_str);
    cmd.used_len = (int)strlen(cmd.buf);
    cmd.total_len = 512;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    ifr.ifr_data = (char *)&cmd;
    int ret = ioctl(fd, SIOCDEVPRIVATE + 1, &ifr);
    int err = errno;
    close(fd);
    if (ret < 0) return -err;
    if (out_buf && out_sz > 0) {
        snprintf(out_buf, out_sz, "%s", cmd.buf);
    }
    return 0;
}

static int set_iface_up(const char *ifname, int promisc) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -errno;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    ifr.ifr_flags |= IFF_UP;
    if (promisc) ifr.ifr_flags |= IFF_PROMISC;
    if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    close(fd);
    return 0;
}

static int cmd_monitor(int enable, int ch, int bw) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "MONITOR %d %d %d 0", enable ? 1 : 0, ch, bw > 0 ? bw : 20);
    int r = send_mtk_priv("wlan0", cmd, NULL, 0);
    if (r < 0) {
        fprintf(stderr, "monitor ioctl failed: %s\n", strerror(-r));
        return 1;
    }
    if (enable) {
        for (int i = 0; i < 15; i++) {
            if (if_nametoindex("radiotap0") != 0) {
                set_iface_up("radiotap0", 1);
                return 0;
            }
            usleep(100000);
        }
        fprintf(stderr, "radiotap0 did not appear\n");
        return 2;
    }
    return 0;
}

static void fmt_mac(const uint8_t *m, char *out) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void print_json_str(const uint8_t *s, size_t len) {
    putchar('"');
    for (size_t i = 0; i < len; i++) {
        uint8_t c = s[i];
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar(c);
        } else if (c >= 0x20 && c < 0x7f) {
            putchar(c);
        } else if (c >= 0x80) {
            putchar(c);
        } else {
            printf("\\u%04x", c);
        }
    }
    putchar('"');
}

static int freq_to_ch(int freq) {
    if (freq == 2484) return 14;
    if (freq >= 2412 && freq <= 2472) return (freq - 2407) / 5;
    if (freq >= 5000 && freq <= 5900) return (freq - 5000) / 5;
    return 0;
}

typedef struct {
    uint16_t freq;
    int8_t rssi;
    int has_rssi;
    uint8_t flags;
    int has_flags;
} rt_info;

static void parse_radiotap(const uint8_t *pkt, size_t len, rt_info *info, size_t *rt_len_out) {
    memset(info, 0, sizeof(*info));
    if (len < 8) {
        *rt_len_out = len;
        return;
    }
    uint16_t rt_len = (uint16_t)(pkt[2] | (pkt[3] << 8));
    *rt_len_out = rt_len;
    if (rt_len > len || rt_len < 8) return;
    uint32_t present = (uint32_t)(pkt[4] | (pkt[5] << 8) | (pkt[6] << 16) | (pkt[7] << 24));
    size_t off = 8;
    uint32_t p = present;
    while (p & 0x80000000U) {
        if (off + 4 > rt_len) return;
        p = (uint32_t)(pkt[off] | (pkt[off + 1] << 8) | (pkt[off + 2] << 16) | (pkt[off + 3] << 24));
        off += 4;
    }
    if (present & (1U << 0)) {
        off = (off + 7U) & ~7U;
        off += 8;
    }
    if (present & (1U << 1)) {
        if (off + 1 <= rt_len) {
            info->flags = pkt[off];
            info->has_flags = 1;
        }
        off += 1;
    }
    if (present & (1U << 2)) {
        off += 1;
    }
    if (present & (1U << 3)) {
        off = (off + 1U) & ~1U;
        if (off + 4 <= rt_len) {
            info->freq = (uint16_t)(pkt[off] | (pkt[off + 1] << 8));
        }
        off += 4;
    }
    if (present & (1U << 4)) {
        off += 2;
    }
    if (present & (1U << 5)) {
        if (off + 1 <= rt_len) {
            info->rssi = (int8_t)pkt[off];
            info->has_rssi = 1;
        }
        off += 1;
    }
}

static void handle_frame(const uint8_t *pkt, size_t caplen, int cur_ch) {
    size_t rt_len = 0;
    rt_info rt;
    parse_radiotap(pkt, caplen, &rt, &rt_len);
    if (rt_len >= caplen) return;
    if (rt.has_flags && (rt.flags & 0x40)) return;
    const uint8_t *f = pkt + rt_len;
    size_t flen = caplen - rt_len;
    if (rt.has_flags && (rt.flags & 0x10) && flen >= 4) flen -= 4;
    if (flen < 24) return;
    uint8_t fc0 = f[0];
    uint8_t fc1 = f[1];
    uint8_t type = (uint8_t)((fc0 >> 2) & 0x3);
    uint8_t subtype = (uint8_t)((fc0 >> 4) & 0xF);
    int ch = rt.freq ? freq_to_ch(rt.freq) : cur_ch;
    int rssi = rt.has_rssi ? rt.rssi : 0;

    if (type == 0) {
        char da[18], sa[18], bssid[18];
        fmt_mac(f + 4, da);
        fmt_mac(f + 10, sa);
        fmt_mac(f + 16, bssid);

        if (subtype == 8 || subtype == 5) {
            if (flen < 36) return;
            uint16_t capab = (uint16_t)(f[34] | (f[35] << 8));
            int privacy = (capab & 0x0010) ? 1 : 0;
            const uint8_t *ssid_ptr = NULL;
            size_t ssid_len = 0;
            int ds_ch = 0;
            int has_rsn = 0, has_wpa = 0, has_wps = 0;
            int has_psk = 0, has_sae = 0, has_eap = 0;
            int has_ccmp = 0, has_tkip = 0;
            int mfpc = 0, mfpr = 0;

            size_t ie = 36;
            while (ie + 2 <= flen) {
                uint8_t id = f[ie];
                uint8_t l = f[ie + 1];
                if (ie + 2 + l > flen) break;
                const uint8_t *v = f + ie + 2;
                if (id == 0) {
                    ssid_ptr = v;
                    ssid_len = l;
                } else if (id == 3 && l >= 1) {
                    ds_ch = v[0];
                } else if (id == 48 && l >= 8) {
                    has_rsn = 1;
                    if (v[2] == 0x00 && v[3] == 0x0f && v[4] == 0xac) {
                        if (v[5] == 4) has_ccmp = 1;
                        if (v[5] == 2) has_tkip = 1;
                    }
                    size_t p_off = 6;
                    uint16_t pc = (uint16_t)(v[p_off] | (v[p_off + 1] << 8));
                    p_off += 2;
                    for (uint16_t i = 0; i < pc && p_off + 4 <= l; i++, p_off += 4) {
                        if (v[p_off] == 0x00 && v[p_off + 1] == 0x0f && v[p_off + 2] == 0xac) {
                            if (v[p_off + 3] == 4) has_ccmp = 1;
                            if (v[p_off + 3] == 2) has_tkip = 1;
                        }
                    }
                    if (p_off + 2 <= l) {
                        uint16_t ac = (uint16_t)(v[p_off] | (v[p_off + 1] << 8));
                        p_off += 2;
                        for (uint16_t i = 0; i < ac && p_off + 4 <= l; i++, p_off += 4) {
                            if (v[p_off] == 0x00 && v[p_off + 1] == 0x0f && v[p_off + 2] == 0xac) {
                                uint8_t akm = v[p_off + 3];
                                if (akm == 2 || akm == 4 || akm == 6) has_psk = 1;
                                else if (akm == 8 || akm == 9 || akm == 18 || akm == 24) has_sae = 1;
                                else if (akm == 1 || akm == 3 || akm == 5 || akm == 12) has_eap = 1;
                            }
                        }
                    }
                    if (p_off + 2 <= l) {
                        uint16_t rsn_cap = (uint16_t)(v[p_off] | (v[p_off + 1] << 8));
                        mfpr = (rsn_cap & 0x0040) ? 1 : 0;
                        mfpc = (rsn_cap & 0x0080) ? 1 : 0;
                    }
                } else if (id == 221 && l >= 4) {
                    if (v[0] == 0x00 && v[1] == 0x50 && v[2] == 0xf2 && v[3] == 0x01) has_wpa = 1;
                    if (v[0] == 0x00 && v[1] == 0x50 && v[2] == 0xf2 && v[3] == 0x04) has_wps = 1;
                }
                ie += 2 + l;
            }

            int hidden = 0;
            if (!ssid_ptr || ssid_len == 0) {
                hidden = 1;
            } else {
                int all_zero = 1;
                for (size_t i = 0; i < ssid_len; i++) {
                    if (ssid_ptr[i] != 0) { all_zero = 0; break; }
                }
                if (all_zero) hidden = 1;
            }

            const char *sec = "OPEN";
            if (!privacy) sec = "OPEN";
            else if (has_rsn && has_sae && has_psk) sec = "WPA2/WPA3";
            else if (has_rsn && has_sae) sec = "WPA3-SAE";
            else if (has_rsn && has_eap) sec = "WPA2/3-ENT";
            else if (has_rsn && has_wpa) sec = "WPA/WPA2";
            else if (has_rsn) sec = "WPA2-PSK";
            else if (has_wpa) sec = "WPA-TKIP";
            else sec = "WEP";

            const char *pmf = "None";
            if (mfpr) pmf = "Required";
            else if (mfpc) pmf = "Capable";

            const char *cipher = has_ccmp && has_tkip ? "CCMP+TKIP" : (has_ccmp ? "CCMP" : (has_tkip ? "TKIP" : "NONE"));

            printf("{\"ev\":\"ap\",\"bssid\":\"%s\",\"ssid\":", bssid);
            if (hidden || !ssid_ptr) printf("\"\"");
            else print_json_str(ssid_ptr, ssid_len);
            printf(",\"hidden\":%d,\"ch\":%d,\"freq\":%u,\"rssi\":%d,\"sec\":\"%s\",\"cipher\":\"%s\",\"pmf\":\"%s\",\"wps\":%d,\"probe_resp\":%d}\n",
                   hidden, ds_ch ? ds_ch : ch, rt.freq, rssi, sec, cipher, pmf, has_wps, subtype == 5 ? 1 : 0);
            fflush(stdout);
        } else if (subtype == 4 || subtype == 0) {
            size_t ie = (subtype == 0) ? 28 : 24;
            if (flen <= ie + 2) return;
            if (f[ie] == 0) {
                uint8_t l = f[ie + 1];
                if (ie + 2 + l <= flen && l > 0) {
                    int all_zero = 1;
                    for (uint8_t i = 0; i < l; i++) if (f[ie + 2 + i] != 0) { all_zero = 0; break; }
                    if (!all_zero) {
                        printf("{\"ev\":\"probe\",\"sa\":\"%s\",\"bssid\":\"%s\",\"ssid\":", sa, bssid);
                        print_json_str(f + ie + 2, l);
                        printf(",\"ch\":%d,\"rssi\":%d}\n", ch, rssi);
                        fflush(stdout);
                    }
                }
            }
        } else if (subtype == 12 || subtype == 10) {
            uint16_t reason = (flen >= 26) ? (uint16_t)(f[24] | (f[25] << 8)) : 0;
            printf("{\"ev\":\"deauth\",\"subtype\":%u,\"sa\":\"%s\",\"da\":\"%s\",\"bssid\":\"%s\",\"reason\":%u,\"ch\":%d,\"rssi\":%d}\n",
                   subtype, sa, da, bssid, reason, ch, rssi);
            fflush(stdout);
        }
    } else if (type == 2) {
        size_t hdr_len = 24;
        if ((fc1 & 0x03) == 0x03) hdr_len += 6;
        if (subtype & 0x08) hdr_len += 2;
        if (fc1 & 0x80) hdr_len += 4;
        if (flen >= hdr_len + 8) {
            const uint8_t *llc = f + hdr_len;
            if (llc[0] == 0xaa && llc[1] == 0xaa && llc[2] == 0x03 &&
                llc[3] == 0x00 && llc[4] == 0x00 && llc[5] == 0x00 &&
                llc[6] == 0x88 && llc[7] == 0x8e) {
                char a1[18], a2[18], a3[18];
                fmt_mac(f + 4, a1);
                fmt_mac(f + 10, a2);
                fmt_mac(f + 16, a3);
                const char *bssid = (fc1 & 0x01) ? a1 : ((fc1 & 0x02) ? a2 : a3);
                int key_info = 0;
                if (flen >= hdr_len + 8 + 7) {
                    key_info = (llc[8 + 5] << 8) | llc[8 + 6];
                }
                printf("{\"ev\":\"eapol\",\"bssid\":\"%s\",\"sa\":\"%s\",\"da\":\"%s\",\"key_info\":%d,\"ch\":%d,\"rssi\":%d}\n",
                       bssid, a2, a1, key_info, ch, rssi);
                fflush(stdout);
            }
        }
    }
}

static int open_radiotap_sock(void) {
    unsigned int ifidx = if_nametoindex("radiotap0");
    if (ifidx == 0) return -ENODEV;
    int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (s < 0) return -errno;
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)ifidx;
    if (bind(s, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        int err = errno;
        close(s);
        return -err;
    }
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 250000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return s;
}

static int cmd_sniff(const char *channels_csv, int bw, int hop_ms, int duration_sec, const char *pcap_path) {
    int chans[64];
    int n_ch = 0;
    char copy[256];
    snprintf(copy, sizeof(copy), "%s", channels_csv);
    char *saveptr = NULL;
    char *tok = strtok_r(copy, ",", &saveptr);
    while (tok && n_ch < 64) {
        int c = atoi(tok);
        if (c > 0) chans[n_ch++] = c;
        tok = strtok_r(NULL, ",", &saveptr);
    }
    if (n_ch == 0) {
        chans[0] = 6;
        n_ch = 1;
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    int ch_idx = 0;
    if (cmd_monitor(1, chans[0], bw) != 0) return 1;

    FILE *pcap = NULL;
    if (pcap_path && pcap_path[0]) {
        pcap = fopen(pcap_path, "wb");
        if (pcap) {
            uint8_t ghdr[24];
            uint32_t magic = 0xa1b2c3d4U;
            uint16_t maj = 2, min = 4;
            int32_t tz = 0;
            uint32_t sf = 0, snap = 65535U, lt = 127U;
            memcpy(ghdr + 0, &magic, 4);
            memcpy(ghdr + 4, &maj, 2);
            memcpy(ghdr + 6, &min, 2);
            memcpy(ghdr + 8, &tz, 4);
            memcpy(ghdr + 12, &sf, 4);
            memcpy(ghdr + 16, &snap, 4);
            memcpy(ghdr + 20, &lt, 4);
            fwrite(ghdr, 1, 24, pcap);
            fflush(pcap);
        }
    }

    int sock = open_radiotap_sock();
    if (sock < 0) {
        fprintf(stderr, "open radiotap0 failed: %s\n", strerror(-sock));
        if (pcap) fclose(pcap);
        cmd_monitor(0, chans[0], bw);
        return 2;
    }

    printf("{\"ev\":\"status\",\"state\":\"running\",\"ch\":%d,\"bw\":%d}\n", chans[0], bw);
    fflush(stdout);

    uint64_t t_start = now_ms();
    uint64_t t_last_hop = t_start;
    uint8_t buf[4096];

    while (g_running) {
        uint64_t now = now_ms();
        if (duration_sec > 0 && (now - t_start) >= (uint64_t)duration_sec * 1000ULL) break;

        if (n_ch > 1 && hop_ms > 0 && (now - t_last_hop) >= (uint64_t)hop_ms) {
            ch_idx = (ch_idx + 1) % n_ch;
            t_last_hop = now;
            char mcmd[64];
            snprintf(mcmd, sizeof(mcmd), "MONITOR 1 %d %d 0", chans[ch_idx], bw);
            send_mtk_priv("wlan0", mcmd, NULL, 0);
            printf("{\"ev\":\"hop\",\"ch\":%d}\n", chans[ch_idx]);
            fflush(stdout);
        }

        ssize_t n = recv(sock, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
            if (errno == ENETDOWN || errno == ENODEV || errno == ENXIO) {
                close(sock);
                sock = -1;
                printf("{\"ev\":\"status\",\"state\":\"reopening\"}\n");
                fflush(stdout);
                usleep(150000);
                if (cmd_monitor(1, chans[ch_idx], bw) == 0) {
                    sock = open_radiotap_sock();
                    if (sock >= 0) {
                        printf("{\"ev\":\"status\",\"state\":\"running\",\"ch\":%d,\"bw\":%d}\n", chans[ch_idx], bw);
                        fflush(stdout);
                        continue;
                    }
                }
                break;
            }
            break;
        }
        if (n > 0) {
            if (pcap) {
                struct timeval tv;
                gettimeofday(&tv, NULL);
                uint32_t ts_sec = (uint32_t)tv.tv_sec;
                uint32_t ts_usec = (uint32_t)tv.tv_usec;
                uint32_t cl = (uint32_t)n;
                uint8_t phdr[16];
                memcpy(phdr + 0, &ts_sec, 4);
                memcpy(phdr + 4, &ts_usec, 4);
                memcpy(phdr + 8, &cl, 4);
                memcpy(phdr + 12, &cl, 4);
                fwrite(phdr, 1, 16, pcap);
                fwrite(buf, 1, (size_t)n, pcap);
                fflush(pcap);
            }
            handle_frame(buf, (size_t)n, chans[ch_idx]);
        }
    }

    if (sock >= 0) close(sock);
    if (pcap) fclose(pcap);
    cmd_monitor(0, chans[ch_idx], bw);
    printf("{\"ev\":\"status\",\"state\":\"stopped\"}\n");
    fflush(stdout);
    return 0;
}

typedef struct {
    struct nlmsghdr nlh;
    struct genlmsghdr gnlh;
    char buf[2048];
} nl_req_t;

static int nla_add(nl_req_t *req, int max_sz, uint16_t type, const void *data, uint16_t len) {
    struct nlattr *nla = (struct nlattr *)(((char *)req) + NLMSG_ALIGN(req->nlh.nlmsg_len));
    int alen = NLA_ALIGN(NLA_HDRLEN + len);
    if ((int)NLMSG_ALIGN(req->nlh.nlmsg_len) + alen > max_sz) return -1;
    nla->nla_type = type;
    nla->nla_len = (uint16_t)(NLA_HDRLEN + len);
    if (len > 0 && data) memcpy((char *)nla + NLA_HDRLEN, data, len);
    req->nlh.nlmsg_len = (uint32_t)(NLMSG_ALIGN(req->nlh.nlmsg_len) + alen);
    return 0;
}

static int nl_get_family_id(int sock, const char *name) {
    nl_req_t req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    req.nlh.nlmsg_type = GENL_ID_CTRL;
    req.nlh.nlmsg_flags = NLM_F_REQUEST;
    req.nlh.nlmsg_seq = 1;
    req.gnlh.cmd = CTRL_CMD_GETFAMILY;
    req.gnlh.version = 1;
    nla_add(&req, sizeof(req), CTRL_ATTR_FAMILY_NAME, name, (uint16_t)(strlen(name) + 1));
    if (send(sock, &req, req.nlh.nlmsg_len, 0) < 0) return -errno;

    uint8_t resp[4096];
    ssize_t n = recv(sock, resp, sizeof(resp), 0);
    if (n < 0) return -errno;
    struct nlmsghdr *nlh = (struct nlmsghdr *)resp;
    if (nlh->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(nlh);
        return e->error;
    }
    int attr_len = (int)nlh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
    struct nlattr *nla = (struct nlattr *)((char *)NLMSG_DATA(nlh) + GENL_HDRLEN);
    while (attr_len >= (int)sizeof(struct nlattr)) {
        if (nla->nla_type == CTRL_ATTR_FAMILY_ID && nla->nla_len >= NLA_HDRLEN + 2) {
            uint16_t id = 0;
            memcpy(&id, (char *)nla + NLA_HDRLEN, 2);
            return id;
        }
        int step = NLA_ALIGN(nla->nla_len);
        if (step <= 0 || step > attr_len) break;
        attr_len -= step;
        nla = (struct nlattr *)((char *)nla + step);
    }
    return -ENOENT;
}

static int cmd_probe_mgmt(const char *ifname, uint32_t freq_mhz) {
    unsigned int ifidx = if_nametoindex(ifname);
    if (ifidx == 0) {
        fprintf(stderr, "interface not found\n");
        return 1;
    }
    int fd_mac = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    if (ioctl(fd_mac, SIOCGIFHWADDR, &ifr) < 0) {
        close(fd_mac);
        return 1;
    }
    close(fd_mac);
    uint8_t *mac = (uint8_t *)ifr.ifr_hwaddr.sa_data;

    int sock = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    if (sock < 0) return 1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(sock);
        return 1;
    }
    int fam = nl_get_family_id(sock, "nl80211");
    if (fam < 0) {
        close(sock);
        fprintf(stderr, "nl80211 resolve failed: %d\n", fam);
        return 1;
    }

    uint8_t frame[] = {
        0x40, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, 0x00,
        0x00, 0x0d, 'Z','T','E','_','A','U','D','I','T','_','P','R','B'
    };

    nl_req_t req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    req.nlh.nlmsg_type = (uint16_t)fam;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.nlh.nlmsg_seq = 2;
    req.gnlh.cmd = NL80211_CMD_FRAME;
    req.gnlh.version = 1;
    uint32_t uif = (uint32_t)ifidx;
    nla_add(&req, sizeof(req), NL80211_ATTR_IFINDEX, &uif, 4);
    nla_add(&req, sizeof(req), NL80211_ATTR_WIPHY_FREQ, &freq_mhz, 4);
    nla_add(&req, sizeof(req), NL80211_ATTR_FRAME, frame, sizeof(frame));

    if (send(sock, &req, req.nlh.nlmsg_len, 0) < 0) {
        close(sock);
        return 1;
    }
    uint8_t resp[2048];
    ssize_t n = recv(sock, resp, sizeof(resp), 0);
    close(sock);
    if (n >= (ssize_t)NLMSG_HDRLEN) {
        struct nlmsghdr *nlh = (struct nlmsghdr *)resp;
        if (nlh->nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(nlh);
            printf("{\"ev\":\"mgmt_tx\",\"status\":%d,\"msg\":\"%s\"}\n",
                   e->error, e->error == 0 ? "OK" : strerror(-e->error));
            return e->error == 0 ? 0 : 1;
        }
    }
    printf("{\"ev\":\"mgmt_tx\",\"status\":0,\"msg\":\"OK\"}\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    if (strcmp(argv[1], "monitor") == 0 && argc >= 5) {
        return cmd_monitor(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
    }
    if (strcmp(argv[1], "sniff") == 0 && argc >= 5) {
        const char *pcap = (argc >= 6) ? argv[5] : NULL;
        int bw = (argc >= 7) ? atoi(argv[6]) : 20;
        return cmd_sniff(argv[2], bw, atoi(argv[3]), atoi(argv[4]), pcap);
    }
    if (strcmp(argv[1], "priv") == 0 && argc >= 4) {
        char cmd[512];
        memset(cmd, 0, sizeof(cmd));
        for (int i = 3; i < argc; i++) {
            if (i > 3) strncat(cmd, " ", sizeof(cmd) - strlen(cmd) - 1);
            strncat(cmd, argv[i], sizeof(cmd) - strlen(cmd) - 1);
        }
        int r = send_mtk_priv(argv[2], cmd, NULL, 0);
        if (r < 0) {
            fprintf(stderr, "priv failed: %s\n", strerror(-r));
            return 1;
        }
        printf("OK\n");
        return 0;
    }
    if (strcmp(argv[1], "probe-mgmt") == 0 && argc >= 4) {
        return cmd_probe_mgmt(argv[2], (uint32_t)atoi(argv[3]));
    }
    return 1;
}

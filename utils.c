//############## LLM Generated Code Begins ##############
#define _DEFAULT_SOURCE

#include "utils.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <net/ethernet.h>
#include <net/if_arp.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>

#define TCP_RELATIVE_MAX_ENTRIES 512

typedef struct {
    int in_use;
    uint8_t addr_version;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_base;
    int seq_base_valid;
} tcp_relative_entry_t;

static tcp_relative_entry_t g_tcp_relative_entries[TCP_RELATIVE_MAX_ENTRIES];
static size_t g_tcp_relative_next_slot = 0;

static tcp_relative_entry_t *tcp_relative_find(uint8_t addr_version,
                                               const uint8_t *src_ip,
                                               const uint8_t *dst_ip,
                                               uint16_t src_port,
                                               uint16_t dst_port);
static tcp_relative_entry_t *tcp_relative_get(uint8_t addr_version,
                                              const uint8_t *src_ip,
                                              const uint8_t *dst_ip,
                                              uint16_t src_port,
                                              uint16_t dst_port,
                                              int create);

void utils_format_mac_addr(const u_char *addr, char *buffer, size_t length) {
    if (buffer == NULL || length == 0) {
        return;
    }
    if (length < 18) {
        buffer[0] = '\0';
        return;
    }
    snprintf(buffer, length, "%02X:%02X:%02X:%02X:%02X:%02X",
             addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
}

const char *utils_ethertype_to_string(uint16_t value) {
    switch (value) {
    case ETHERTYPE_IP:
        return "IPv4";
    case ETHERTYPE_IPV6:
        return "IPv6";
    case ETHERTYPE_ARP:
        return "ARP";
    default:
        return "Unknown";
    }
}

const char *utils_protocol_to_string(uint8_t proto) {
    switch (proto) {
    case IPPROTO_TCP:
        return "TCP";
    case IPPROTO_UDP:
        return "UDP";
    case IPPROTO_ICMP:
        return "ICMP";
    case IPPROTO_ICMPV6:
        return "ICMPv6";
    default:
        return "Unknown";
    }
}

const char *utils_service_name(uint16_t port) {
    switch (port) {
    case 20:
    case 21:
        return "FTP";
    case 22:
        return "SSH";
    case 23:
        return "Telnet";
    case 25:
        return "SMTP";
    case 53:
        return "DNS";
    case 67:
    case 68:
        return "DHCP";
    case 80:
        return "HTTP";
    case 110:
        return "POP3";
    case 123:
        return "NTP";
    case 143:
        return "IMAP";
    case 161:
    case 162:
        return "SNMP";
    case 389:
        return "LDAP";
    case 443:
        return "HTTPS/TLS";
    case 465:
        return "SMTPS";
    case 587:
        return "Submission";
    case 993:
        return "IMAPS";
    case 995:
        return "POP3S";
    default:
        return "Unknown";
    }
}

const char *utils_identify_application(uint16_t src_port, uint16_t dst_port, uint16_t *port_used) {
    const char *name = utils_service_name(dst_port);
    if (name != NULL && strcmp(name, "Unknown") != 0) {
        if (port_used != NULL) {
            *port_used = dst_port;
        }
        return name;
    }

    name = utils_service_name(src_port);
    if (name != NULL && strcmp(name, "Unknown") != 0) {
        if (port_used != NULL) {
            *port_used = src_port;
        }
        return name;
    }

    if (port_used != NULL) {
        *port_used = dst_port;
    }
    return "Unknown";
}

const char *utils_arp_operation_to_string(uint16_t op) {
    switch (op) {
    case ARPOP_REQUEST:
        return "Request";
    case ARPOP_REPLY:
        return "Reply";
    case ARPOP_RREQUEST:
        return "RARP Request";
    case ARPOP_RREPLY:
        return "RARP Reply";
    case ARPOP_InREQUEST:
        return "InARP Request";
    case ARPOP_InREPLY:
        return "InARP Reply";
    default:
        return "Unknown";
    }
}

void utils_format_ipv4_flags(uint16_t flags_fragment, char *buffer, size_t length) {
    const struct {
        uint16_t mask;
        const char *label;
    } flag_defs[] = {
        {IP_RF, "RF"},
        {IP_DF, "DF"},
        {IP_MF, "MF"},
    };
    int first = 1;
    size_t used = 0;

    if (buffer == NULL || length == 0) {
        return;
    }

    buffer[0] = '[';
    used = 1;

    for (size_t i = 0; i < sizeof(flag_defs) / sizeof(flag_defs[0]); ++i) {
        if ((flags_fragment & flag_defs[i].mask) != 0) {
            if (!first) {
                if (used + 2 < length) {
                    buffer[used++] = ',';
                    buffer[used++] = ' ';
                }
            }
            size_t label_len = strlen(flag_defs[i].label);
            if (used + label_len < length) {
                memcpy(buffer + used, flag_defs[i].label, label_len);
                used += label_len;
                first = 0;
            }
        }
    }

    if (first) {
        const char none[] = "None";
        size_t none_len = sizeof(none) - 1;
        if (used + none_len < length) {
            memcpy(buffer + used, none, none_len);
            used += none_len;
        }
    }

    if (used + 1 < length) {
        buffer[used++] = ']';
    }
    buffer[used < length ? used : length - 1] = '\0';
}

void utils_format_tcp_flags(uint8_t flags, char *buffer, size_t length) {
    const struct {
        uint8_t mask;
        const char *label;
    } flag_defs[] = {
        {TH_FIN, "FIN"},
        {TH_SYN, "SYN"},
        {TH_RST, "RST"},
        {TH_PUSH, "PSH"},
        {TH_ACK, "ACK"},
        {TH_URG, "URG"},
#ifdef TH_ECE
        {TH_ECE, "ECE"},
#endif
#ifdef TH_CWR
        {TH_CWR, "CWR"},
#endif
    };
    int first = 1;
    size_t used = 0;

    if (buffer == NULL || length == 0) {
        return;
    }

    buffer[0] = '[';
    used = 1;

    for (size_t i = 0; i < sizeof(flag_defs) / sizeof(flag_defs[0]); ++i) {
        if ((flags & flag_defs[i].mask) != 0) {
            if (!first) {
                if (used + 2 < length) {
                    buffer[used++] = ',';
                    buffer[used++] = ' ';
                }
            }
            size_t label_len = strlen(flag_defs[i].label);
            if (used + label_len < length) {
                memcpy(buffer + used, flag_defs[i].label, label_len);
                used += label_len;
                first = 0;
            }
        }
    }

    if (first) {
        const char none[] = "NONE";
        size_t none_len = sizeof(none) - 1;
        if (used + none_len < length) {
            memcpy(buffer + used, none, none_len);
            used += none_len;
        }
    }

    if (used + 1 < length) {
        buffer[used++] = ']';
    }
    buffer[used < length ? used : length - 1] = '\0';
}

void utils_hexdump(const u_char *data, size_t length) {
    if (data == NULL || length == 0) {
        printf("(no data)\n");
        return;
    }

    for (size_t offset = 0; offset < length; offset += 16) {
        size_t chunk = length - offset;
        if (chunk > 16) {
            chunk = 16;
        }
        for (size_t i = 0; i < chunk; ++i) {
            printf("%02X ", data[offset + i]);
        }
        for (size_t i = chunk; i < 16; ++i) {
            printf("   ");
        }
        printf(" ");
        for (size_t i = 0; i < chunk; ++i) {
            unsigned char c = data[offset + i];
            printf("%c", isprint(c) ? c : '.');
        }
        printf("\n");
    }
}

void utils_print_layer_hexdump(const char *label, const u_char *data, size_t length) {
    if (label != NULL) {
        printf("%s:\n", label);
    }
    utils_hexdump(data, length);
}

void utils_print_full_hexdump(const u_char *data, size_t length) {
    printf("Full Frame (%zu bytes):\n", length);
    utils_hexdump(data, length);
}

void utils_format_timestamp(const struct timeval *ts, char *buffer, size_t length) {
    struct tm *local_time = NULL;
    time_t seconds = ts->tv_sec;
    local_time = localtime(&seconds);
    if (local_time == NULL) {
        snprintf(buffer, length, "unknown");
        return;
    }
    strftime(buffer, length, "%Y-%m-%d %H:%M:%S", local_time);
    size_t used = strlen(buffer);
    if (used < length) {
        snprintf(buffer + used, length - used, ".%06ld", (long)ts->tv_usec);
    }
}

void utils_tcp_relative_reset(void) {
    memset(g_tcp_relative_entries, 0, sizeof(g_tcp_relative_entries));
    g_tcp_relative_next_slot = 0;
}

static tcp_relative_entry_t *tcp_relative_find(uint8_t addr_version,
                                               const uint8_t *src_ip,
                                               const uint8_t *dst_ip,
                                               uint16_t src_port,
                                               uint16_t dst_port) {
    for (size_t i = 0; i < TCP_RELATIVE_MAX_ENTRIES; ++i) {
        tcp_relative_entry_t *entry = &g_tcp_relative_entries[i];
        if (!entry->in_use) {
            continue;
        }
        if (entry->addr_version != addr_version) {
            continue;
        }
        if (entry->src_port != src_port || entry->dst_port != dst_port) {
            continue;
        }
        if (memcmp(entry->src_ip, src_ip, sizeof(entry->src_ip)) != 0) {
            continue;
        }
        if (memcmp(entry->dst_ip, dst_ip, sizeof(entry->dst_ip)) != 0) {
            continue;
        }
        return entry;
    }
    return NULL;
}

static tcp_relative_entry_t *tcp_relative_allocate(void) {
    for (size_t i = 0; i < TCP_RELATIVE_MAX_ENTRIES; ++i) {
        if (!g_tcp_relative_entries[i].in_use) {
            return &g_tcp_relative_entries[i];
        }
    }

    tcp_relative_entry_t *entry = &g_tcp_relative_entries[g_tcp_relative_next_slot];
    g_tcp_relative_next_slot = (g_tcp_relative_next_slot + 1) % TCP_RELATIVE_MAX_ENTRIES;
    return entry;
}

static tcp_relative_entry_t *tcp_relative_get(uint8_t addr_version,
                                              const uint8_t *src_ip,
                                              const uint8_t *dst_ip,
                                              uint16_t src_port,
                                              uint16_t dst_port,
                                              int create) {
    tcp_relative_entry_t *entry = tcp_relative_find(addr_version, src_ip, dst_ip, src_port, dst_port);
    if (entry != NULL || !create) {
        return entry;
    }

    entry = tcp_relative_allocate();
    if (entry == NULL) {
        return NULL;
    }

    memset(entry, 0, sizeof(*entry));
    entry->in_use = 1;
    entry->addr_version = addr_version;
    memcpy(entry->src_ip, src_ip, sizeof(entry->src_ip));
    memcpy(entry->dst_ip, dst_ip, sizeof(entry->dst_ip));
    entry->src_port = src_port;
    entry->dst_port = dst_port;
    entry->seq_base_valid = 0;

    return entry;
}

void utils_tcp_compute_relative(uint8_t addr_version,
                                const uint8_t *src_ip,
                                const uint8_t *dst_ip,
                                uint16_t src_port,
                                uint16_t dst_port,
                                uint32_t seq,
                                uint32_t ack,
                                uint32_t *relative_seq,
                                int *has_relative_seq,
                                uint32_t *relative_ack,
                                int *has_relative_ack) {
    if (has_relative_seq != NULL) {
        *has_relative_seq = 0;
    }
    if (has_relative_ack != NULL) {
        *has_relative_ack = 0;
    }
    if (relative_seq != NULL) {
        *relative_seq = 0;
    }
    if (relative_ack != NULL) {
        *relative_ack = 0;
    }

    if (addr_version != 4 && addr_version != 6) {
        return;
    }
    if (src_ip == NULL || dst_ip == NULL) {
        return;
    }

    tcp_relative_entry_t *entry = tcp_relative_get(addr_version, src_ip, dst_ip, src_port, dst_port, 1);
    if (entry != NULL) {
        if (!entry->seq_base_valid) {
            entry->seq_base = seq;
            entry->seq_base_valid = 1;
        }
        if (entry->seq_base_valid && relative_seq != NULL) {
            *relative_seq = seq - entry->seq_base;
            if (has_relative_seq != NULL) {
                *has_relative_seq = 1;
            }
        }
    }

    tcp_relative_entry_t *reverse = tcp_relative_get(addr_version, dst_ip, src_ip, dst_port, src_port, 0);
    if (reverse != NULL && reverse->seq_base_valid && relative_ack != NULL) {
        *relative_ack = ack - reverse->seq_base;
        if (has_relative_ack != NULL) {
            *has_relative_ack = 1;
        }
    }
}
//############## LLM Generated Code Ends ################

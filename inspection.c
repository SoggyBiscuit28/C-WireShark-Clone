//############## LLM Generated Code Begins ##############
#define _DEFAULT_SOURCE

#include "inspection.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <net/ethernet.h>
#include <net/if_arp.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <pcap/pcap-inttypes.h>
#include <pcap/pcap.h>

#include "constants.h"
#include "decoder.h"
#include "protocol.h"
#include "utils.h"

typedef struct {
    bool has_l4;
    uint8_t protocol;
    size_t header_length;
    size_t payload_length;
    const u_char *payload;
    uint8_t addr_version;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
} l3_detail_t;

typedef struct {
    transport_type_t type;
    uint16_t src_port;
    uint16_t dst_port;
    size_t header_length;
    const u_char *payload;
    size_t payload_length;
} l4_detail_t;

static const stored_packet_t *find_packet_by_id(const capture_session_t *session, unsigned long id);
static void print_session_summary(const capture_session_t *session);
static void print_packet_detailed(const stored_packet_t *packet);

static void print_rule_line(const char *title);
static void print_packet_summary(const stored_packet_t *packet, const char *timestamp);
static void print_hex_bytes(const u_char *data, size_t length);

static uint16_t print_ethernet_section(const u_char *frame, size_t frame_len, size_t *offset);
static uint16_t print_vlan_section(const u_char *frame, size_t frame_len, size_t *offset);
static l3_detail_t print_ipv4_section(const u_char *frame, size_t frame_len, size_t *offset);
static l3_detail_t print_ipv6_section(const u_char *frame, size_t frame_len, size_t *offset);
static void print_arp_section(const u_char *frame, size_t frame_len, size_t offset);
static l4_detail_t print_tcp_section(const u_char *frame, size_t frame_len, size_t *offset, size_t upper_bound, const l3_detail_t *l3_info);
static l4_detail_t print_udp_section(const u_char *frame, size_t frame_len, size_t *offset, size_t upper_bound);
static void print_payload_section(const l4_detail_t *l4, size_t payload_offset);

void inspection_show_last_session(const capture_session_t *session) {
    if (session == NULL || !capture_session_has_packets(session)) {
        printf("[C-Shark] No captured session available. Please sniff traffic first.\n");
        return;
    }

    print_session_summary(session);

    char input[MAX_USER_INPUT];

    while (1) {
        printf("\nEnter Packet ID to inspect (0 to return): ");
        fflush(stdout);

        if (fgets(input, sizeof(input), stdin) == NULL) {
            printf("\n[C-Shark] Ctrl+D detected. Exiting...\n");
            exit(0);
        }

        if (input[0] == '\n') {
            printf("[C-Shark] Please enter a packet ID or 0 to return.\n");
            continue;
        }

        unsigned long requested_id = strtoul(input, NULL, 10);
        if (requested_id == 0) {
            printf("[C-Shark] Returning to main menu.\n");
            break;
        }

        const stored_packet_t *packet = find_packet_by_id(session, requested_id);
        if (packet == NULL) {
            printf("[C-Shark] Packet #%lu not found in last session.\n", requested_id);
            continue;
        }

        print_packet_detailed(packet);
    }
}

static const stored_packet_t *find_packet_by_id(const capture_session_t *session, unsigned long id) {
    if (session == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < session->count; ++i) {
        if (session->packets[i].id == id) {
            return &session->packets[i];
        }
    }
    return NULL;
}

static void print_session_summary(const capture_session_t *session) {
    printf("\n[C-Shark] Last session overview (%zu packet%s)\n",
           session->count, session->count == 1 ? "" : "s");
    printf("Interface: %s | Filter: %s\n",
           capture_session_interface(session),
           capture_session_filter(session));

    for (size_t i = 0; i < session->count; ++i) {
        const stored_packet_t *packet = &session->packets[i];
        char timestamp[SESSION_TEXT_TIMESTAMP] = {0};
        const char *ts = packet->summary.timestamp;
        if (ts[0] == '\0') {
            utils_format_timestamp(&packet->ts, timestamp, sizeof(timestamp));
            ts = timestamp;
        }
        printf("\nPacket #%lu | Timestamp: %s | Length: %u bytes\n",
               packet->id, ts, packet->captured_length);
        if (packet->summary.l2[0] != '\0') {
            printf("  L2: %s\n", packet->summary.l2);
        }
        if (packet->summary.l3[0] != '\0') {
            printf("  L3: %s\n", packet->summary.l3);
        }
        if (packet->summary.l4[0] != '\0') {
            printf("  L4: %s\n", packet->summary.l4);
        }
        if (packet->summary.l7[0] != '\0') {
            printf("  L7: %s\n", packet->summary.l7);
        }
    }
}

static void print_packet_detailed(const stored_packet_t *packet) {
    if (packet == NULL) {
        printf("[C-Shark] Unable to inspect packet (null reference).\n");
        return;
    }
    if (packet->data == NULL || packet->data_length == 0) {
        printf("[C-Shark] Packet #%lu contains no captured data.\n", packet->id);
        return;
    }

    const u_char *frame = packet->data;
    size_t frame_len = packet->data_length;

    char timestamp[SESSION_TEXT_TIMESTAMP];
    utils_format_timestamp(&packet->ts, timestamp, sizeof(timestamp));

    print_rule_line("C-Shark Detailed Packet Analysis");
    print_packet_summary(packet, timestamp);

    printf("\nComplete Frame Hex Dump\n");
    utils_print_full_hexdump(frame, frame_len);

    printf("\nLayer-by-Layer Analysis\n");
    print_rule_line(NULL);

    size_t offset = 0;
    uint16_t ether_type = print_ethernet_section(frame, frame_len, &offset);

    if (ether_type == ETHERTYPE_VLAN || ether_type == ETHERTYPE_QINQ) {
        ether_type = print_vlan_section(frame, frame_len, &offset);
    }

    l3_detail_t l3 = {0};
    l4_detail_t l4 = {0};
    size_t payload_offset = 0;

    switch (ether_type) {
    case ETHERTYPE_IP:
        l3 = print_ipv4_section(frame, frame_len, &offset);
        break;
    case ETHERTYPE_IPV6:
        l3 = print_ipv6_section(frame, frame_len, &offset);
        break;
    case ETHERTYPE_ARP:
        print_arp_section(frame, frame_len, offset);
        break;
    default:
        printf("\nUnknown/Unsupported Network Layer (EtherType 0x%04X)\n", ether_type);
        break;
    }

    if (l3.has_l4) {
        payload_offset = offset;
        size_t available = frame_len > offset ? frame_len - offset : 0;
        if (l3.payload_length > 0 && l3.payload_length < available) {
            available = l3.payload_length;
        }

        switch (l3.protocol) {
        case IPPROTO_TCP:
            l4 = print_tcp_section(frame, frame_len, &offset, available, &l3);
            break;
        case IPPROTO_UDP:
            l4 = print_udp_section(frame, frame_len, &offset, available);
            break;
        default:
            printf("\nTransport Layer: Unsupported protocol %s (%u)\n",
                   utils_protocol_to_string(l3.protocol), l3.protocol);
            break;
        }
    }

    if (l4.type != TRANSPORT_NONE) {
        print_payload_section(&l4, payload_offset);
    } else if (!l3.has_l4) {
        printf("\nNo transport-layer payload present for this packet.\n");
    }

    print_rule_line("End of Packet Analysis");
}

static void print_rule_line(const char *title) {
    if (title != NULL) {
        size_t width = strlen(title);
        printf("\n%s\n", title);
        for (size_t i = 0; i < width; ++i) {
            putchar('=');
        }
        putchar('\n');
    } else {
        printf("----------------------------------------\n");
    }
}

static void print_packet_summary(const stored_packet_t *packet, const char *timestamp) {
    printf("\nPacket Summary\n");
    printf("  Packet ID   : #%lu\n", packet->id);
    printf("  Timestamp   : %s\n", timestamp);
    printf("  Frame Length: %u bytes\n", packet->original_length);
    printf("  Captured    : %u bytes\n", packet->captured_length);
}

static void print_hex_bytes(const u_char *data, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        printf("%02X", data[i]);
        if (i + 1 < length) {
            putchar(' ');
        }
    }
}

static uint16_t print_ethernet_section(const u_char *frame, size_t frame_len, size_t *offset) {
    printf("\nEthernet II Frame (Layer 2)\n");

    if (*offset + sizeof(struct ether_header) > frame_len) {
        printf("  Frame too short for Ethernet header (captured %zu of %zu bytes)\n",
               frame_len - *offset, sizeof(struct ether_header));
        return 0;
    }

    const struct ether_header *eth = (const struct ether_header *)(frame + *offset);
    uint16_t ether_type = ntohs(eth->ether_type);
    char dst_mac[18];
    char src_mac[18];
    utils_format_mac_addr(eth->ether_dhost, dst_mac, sizeof(dst_mac));
    utils_format_mac_addr(eth->ether_shost, src_mac, sizeof(src_mac));

    printf("  Source MAC      : %s (bytes %zu-%zu)\n", src_mac, *offset + 6, *offset + 11);
    printf("    Hex           : ");
    print_hex_bytes(eth->ether_shost, ETHER_ADDR_LEN);
    printf("\n");

    printf("  Destination MAC : %s (bytes %zu-%zu)\n", dst_mac, *offset, *offset + 5);
    printf("    Hex           : ");
    print_hex_bytes(eth->ether_dhost, ETHER_ADDR_LEN);
    printf("\n");

    printf("  EtherType       : 0x%04X (%s) (bytes %zu-%zu)\n",
           ether_type, utils_ethertype_to_string(ether_type), *offset + 12, *offset + 13);

    *offset += sizeof(struct ether_header);
    return ether_type;
}

static uint16_t print_vlan_section(const u_char *frame, size_t frame_len, size_t *offset) {
    printf("\n802.1Q VLAN Tag\n");

    if (*offset + sizeof(vlan_header_t) > frame_len) {
        printf("  VLAN tag truncated (captured %zu of %zu bytes)\n",
               frame_len - *offset, sizeof(vlan_header_t));
        return 0;
    }

    const vlan_header_t *vlan = (const vlan_header_t *)(frame + *offset);
    uint16_t raw_tci = ntohs(vlan->tci);
    uint16_t vlan_id = raw_tci & 0x0FFF;
    uint8_t priority = (raw_tci >> 13) & 0x07;
    uint8_t dei = (raw_tci >> 12) & 0x01;
    uint16_t inner_type = ntohs(vlan->encapsulated_type);

    printf("  Priority (PCP)   : %u (bits 15-13)\n", priority);
    printf("  Drop Eligible    : %u (bit 12)\n", dei);
    printf("  VLAN Identifier  : %u (bytes %zu-%zu)\n", vlan_id, *offset, *offset + 1);
    printf("  Encapsulated Type: 0x%04X (%s) (bytes %zu-%zu)\n",
           inner_type, utils_ethertype_to_string(inner_type), *offset + 2, *offset + 3);

    *offset += sizeof(vlan_header_t);
    return inner_type;
}

static l3_detail_t print_ipv4_section(const u_char *frame, size_t frame_len, size_t *offset) {
    l3_detail_t detail = {0};
    printf("\nIPv4 Header (Layer 3)\n");

    if (*offset + sizeof(struct ip) > frame_len) {
        printf("  Truncated IPv4 header (captured %zu of %zu bytes)\n",
               frame_len - *offset, sizeof(struct ip));
        return detail;
    }

    const u_char *raw = frame + *offset;
    const struct ip *ip_header = (const struct ip *)(frame + *offset);
    size_t remaining = frame_len - *offset;

    uint8_t version = (uint8_t)(raw[0] >> 4);
    uint8_t ihl = (uint8_t)(raw[0] & 0x0F);
    size_t header_len = (size_t)ihl * 4;

    if (header_len < sizeof(struct ip) || header_len > remaining) {
        printf("  Invalid IPv4 header length (%zu bytes)\n", header_len);
        return detail;
    }

    uint8_t tos = raw[1];
    uint8_t dscp = (uint8_t)(tos >> 2);
    uint8_t ecn = (uint8_t)(tos & 0x03);
    uint16_t total_length = (uint16_t)((raw[2] << 8) | raw[3]);
    uint16_t identification = (uint16_t)((raw[4] << 8) | raw[5]);
    uint16_t flags_fragment = (uint16_t)((raw[6] << 8) | raw[7]);
    uint8_t ttl = raw[8];
    uint8_t protocol = raw[9];
    uint16_t checksum = (uint16_t)((raw[10] << 8) | raw[11]);
    struct in_addr src_addr = ip_header->ip_src;
    struct in_addr dst_addr = ip_header->ip_dst;

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &src_addr, src_ip, sizeof(src_ip)) == NULL) {
        strncpy(src_ip, "unknown", sizeof(src_ip));
    }
    if (inet_ntop(AF_INET, &dst_addr, dst_ip, sizeof(dst_ip)) == NULL) {
        strncpy(dst_ip, "unknown", sizeof(dst_ip));
    }

    char flags_buffer[32];
    utils_format_ipv4_flags(flags_fragment, flags_buffer, sizeof(flags_buffer));

    size_t payload_length = 0;
    if (total_length >= header_len) {
        payload_length = total_length - header_len;
    } else if (remaining >= header_len) {
        payload_length = remaining - header_len;
    }

    printf("  Version           : %u (byte %zu)\n", version, *offset);
    printf("  Header Length     : %zu bytes (IHL=%u) (byte %zu)\n", header_len, ihl, *offset);
    printf("  DSCP              : %u | ECN: %u (byte %zu)\n", dscp, ecn, *offset + 1);
    printf("  Total Length      : %u bytes (bytes %zu-%zu)\n", total_length, *offset + 2, *offset + 3);
    printf("  Identification    : 0x%04X (%u) (bytes %zu-%zu)\n",
           identification, identification, *offset + 4, *offset + 5);
    printf("  Flags/Fragment    : %s | Offset: %u (bytes %zu-%zu)\n",
           flags_buffer, flags_fragment & 0x1FFF, *offset + 6, *offset + 7);
    printf("  Time To Live      : %u (byte %zu)\n", ttl, *offset + 8);
    printf("  Protocol          : %s (%u) (byte %zu)\n",
           utils_protocol_to_string(protocol), protocol, *offset + 9);
    printf("  Header Checksum   : 0x%04X (bytes %zu-%zu)\n", checksum, *offset + 10, *offset + 11);
    printf("  Source IP         : %s (bytes %zu-%zu)\n", src_ip, *offset + 12, *offset + 15);
    printf("  Destination IP    : %s (bytes %zu-%zu)\n", dst_ip, *offset + 16, *offset + 19);

    if (header_len > sizeof(struct ip)) {
        size_t options_len = header_len - sizeof(struct ip);
        printf("  Options           : %zu bytes present (bytes %zu-%zu)\n",
               options_len, *offset + sizeof(struct ip), *offset + header_len - 1);
    }

    detail.addr_version = 4;
    memcpy(detail.src_ip, &src_addr, sizeof(src_addr));
    memcpy(detail.dst_ip, &dst_addr, sizeof(dst_addr));
    detail.has_l4 = true;
    detail.protocol = protocol;
    detail.header_length = header_len;
    detail.payload_length = payload_length;
    detail.payload = frame + *offset + header_len;

    *offset += header_len;
    return detail;
}

static l3_detail_t print_ipv6_section(const u_char *frame, size_t frame_len, size_t *offset) {
    l3_detail_t detail = {0};
    printf("\nIPv6 Header (Layer 3)\n");

    if (*offset + sizeof(struct ip6_hdr) > frame_len) {
        printf("  Truncated IPv6 header (captured %zu of %zu bytes)\n",
               frame_len - *offset, sizeof(struct ip6_hdr));
        return detail;
    }

    const struct ip6_hdr *ip6 = (const struct ip6_hdr *)(frame + *offset);
    uint32_t flow = ntohl(ip6->ip6_flow);
    uint8_t version = (uint8_t)((flow >> 28) & 0x0F);
    uint8_t traffic_class = (uint8_t)((flow >> 20) & 0xFF);
    uint32_t flow_label = flow & 0xFFFFF;
    uint16_t payload_length = ntohs(ip6->ip6_plen);
    uint8_t next_header = ip6->ip6_nxt;
    uint8_t hop_limit = ip6->ip6_hlim;

    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];
    if (inet_ntop(AF_INET6, &ip6->ip6_src, src_ip, sizeof(src_ip)) == NULL) {
        strncpy(src_ip, "unknown", sizeof(src_ip));
    }
    if (inet_ntop(AF_INET6, &ip6->ip6_dst, dst_ip, sizeof(dst_ip)) == NULL) {
        strncpy(dst_ip, "unknown", sizeof(dst_ip));
    }

    printf("  Version           : %u (byte %zu)\n", version, *offset);
    printf("  Traffic Class     : %u (byte %zu)\n", traffic_class, *offset);
    printf("  Flow Label        : 0x%05X (bytes %zu-%zu)\n", flow_label, *offset, *offset + 3);
    printf("  Payload Length    : %u bytes (bytes %zu-%zu)\n", payload_length, *offset + 4, *offset + 5);
    printf("  Next Header       : %s (%u) (byte %zu)\n",
           utils_protocol_to_string(next_header), next_header, *offset + 6);
    printf("  Hop Limit         : %u (byte %zu)\n", hop_limit, *offset + 7);
    printf("  Source IP         : %s (bytes %zu-%zu)\n", src_ip, *offset + 8, *offset + 23);
    printf("  Destination IP    : %s (bytes %zu-%zu)\n", dst_ip, *offset + 24, *offset + 39);

    size_t header_len = sizeof(struct ip6_hdr);
    size_t remaining = frame_len - *offset - header_len;
    size_t payload_len = payload_length;
    if (payload_len > remaining) {
        payload_len = remaining;
    }

    detail.addr_version = 6;
    memcpy(detail.src_ip, &ip6->ip6_src, sizeof(ip6->ip6_src));
    memcpy(detail.dst_ip, &ip6->ip6_dst, sizeof(ip6->ip6_dst));
    detail.has_l4 = true;
    detail.protocol = next_header;
    detail.header_length = header_len;
    detail.payload_length = payload_len;
    detail.payload = frame + *offset + header_len;

    *offset += header_len;
    return detail;
}

static void print_arp_section(const u_char *frame, size_t frame_len, size_t offset) {
    printf("\nARP Packet (Layer 3)\n");

    size_t remaining = frame_len > offset ? frame_len - offset : 0;
    if (remaining < sizeof(struct ether_arp)) {
        printf("  Truncated ARP payload (captured %zu of %zu bytes)\n",
               remaining, sizeof(struct ether_arp));
        utils_print_layer_hexdump("ARP Payload (truncated)", frame + offset, remaining);
        return;
    }

    const struct ether_arp *arp = (const struct ether_arp *)(frame + offset);
    uint16_t hw_type = ntohs(arp->ea_hdr.ar_hrd);
    uint16_t proto_type = ntohs(arp->ea_hdr.ar_pro);
    uint8_t hw_len = arp->ea_hdr.ar_hln;
    uint8_t proto_len = arp->ea_hdr.ar_pln;
    uint16_t op = ntohs(arp->ea_hdr.ar_op);

    char sender_mac[18];
    char target_mac[18];
    char sender_ip[INET_ADDRSTRLEN] = "unknown";
    char target_ip[INET_ADDRSTRLEN] = "unknown";

    utils_format_mac_addr(arp->arp_sha, sender_mac, sizeof(sender_mac));
    utils_format_mac_addr(arp->arp_tha, target_mac, sizeof(target_mac));

    if (proto_type == ETHERTYPE_IP && proto_len == 4) {
        (void)inet_ntop(AF_INET, arp->arp_spa, sender_ip, sizeof(sender_ip));
        (void)inet_ntop(AF_INET, arp->arp_tpa, target_ip, sizeof(target_ip));
    }

    printf("  Operation         : %s (%u)\n", utils_arp_operation_to_string(op), op);
    printf("  Hardware Type     : %u | Length: %u\n", hw_type, hw_len);
    printf("  Protocol Type     : 0x%04X | Length: %u\n", proto_type, proto_len);
    printf("  Sender MAC/IP     : %s / %s\n", sender_mac, sender_ip);
    printf("  Target MAC/IP     : %s / %s\n", target_mac, target_ip);

    utils_print_layer_hexdump("ARP Payload", frame + offset, sizeof(struct ether_arp));
}

static l4_detail_t print_tcp_section(const u_char *frame, size_t frame_len, size_t *offset, size_t upper_bound, const l3_detail_t *l3_info) {
    l4_detail_t detail = {0};
    detail.type = TRANSPORT_NONE;

    printf("\nTCP Header (Layer 4)\n");

    size_t remaining = frame_len > *offset ? frame_len - *offset : 0;
    if (remaining < sizeof(struct tcphdr)) {
        printf("  Truncated TCP header (captured %zu of %zu bytes)\n",
               remaining, sizeof(struct tcphdr));
        return detail;
    }

    const struct tcphdr *tcp = (const struct tcphdr *)(frame + *offset);
    size_t header_len = (size_t)tcp->th_off * 4;
    if (header_len < sizeof(struct tcphdr) || header_len > remaining) {
        printf("  Invalid TCP header length (%zu bytes)\n", header_len);
        return detail;
    }

    uint16_t src_port = ntohs(tcp->th_sport);
    uint16_t dst_port = ntohs(tcp->th_dport);
    uint32_t seq = ntohl(tcp->th_seq);
    uint32_t ack = ntohl(tcp->th_ack);
    uint16_t window = ntohs(tcp->th_win);
    uint16_t checksum = ntohs(tcp->th_sum);
    uint16_t urgent = ntohs(tcp->th_urp);
    char flags_buffer[64];
    utils_format_tcp_flags(tcp->th_flags, flags_buffer, sizeof(flags_buffer));

    uint32_t rel_seq = 0;
    uint32_t rel_ack = 0;
    int rel_seq_valid = 0;
    int rel_ack_valid = 0;
    if (l3_info != NULL && l3_info->addr_version != 0) {
        utils_tcp_compute_relative(l3_info->addr_version,
                                   l3_info->src_ip,
                                   l3_info->dst_ip,
                                   src_port,
                                   dst_port,
                                   seq,
                                   ack,
                                   &rel_seq,
                                   &rel_seq_valid,
                                   &rel_ack,
                                   &rel_ack_valid);
    }

    char seq_display[64];
    char ack_display[64];
    if (rel_seq_valid) {
        snprintf(seq_display, sizeof(seq_display), "%" PRIu32 " (raw %" PRIu32 ")", rel_seq, seq);
    } else {
        snprintf(seq_display, sizeof(seq_display), "%" PRIu32, seq);
    }
    if (rel_ack_valid) {
        snprintf(ack_display, sizeof(ack_display), "%" PRIu32 " (raw %" PRIu32 ")", rel_ack, ack);
    } else {
        snprintf(ack_display, sizeof(ack_display), "%" PRIu32, ack);
    }

    const char *src_service = utils_service_name(src_port);
    const char *dst_service = utils_service_name(dst_port);
    bool src_known = src_service != NULL && strcmp(src_service, "Unknown") != 0;
    bool dst_known = dst_service != NULL && strcmp(dst_service, "Unknown") != 0;

    printf("  Source Port       : %u", src_port);
    if (src_known) {
        printf(" (%s)", src_service);
    }
    printf(" (bytes %zu-%zu)\n", *offset, *offset + 1);

    printf("  Destination Port  : %u", dst_port);
    if (dst_known) {
        printf(" (%s)", dst_service);
    }
    printf(" (bytes %zu-%zu)\n", *offset + 2, *offset + 3);
    printf("  Sequence Number   : %s (bytes %zu-%zu)\n", seq_display, *offset + 4, *offset + 7);
    printf("  Acknowledgement   : %s (bytes %zu-%zu)\n", ack_display, *offset + 8, *offset + 11);
    printf("  Header Length     : %zu bytes (Data Offset=%u) (byte %zu)\n",
           header_len, tcp->th_off, *offset + 12);
    printf("  Flags             : %s (byte %zu)\n", flags_buffer, *offset + 13);
    printf("  Window Size       : %u (bytes %zu-%zu)\n", window, *offset + 14, *offset + 15);
    printf("  Checksum          : 0x%04X (bytes %zu-%zu)\n", checksum, *offset + 16, *offset + 17);
    printf("  Urgent Pointer    : %u (bytes %zu-%zu)\n", urgent, *offset + 18, *offset + 19);

    if (header_len > sizeof(struct tcphdr)) {
        size_t options_len = header_len - sizeof(struct tcphdr);
        printf("  TCP Options       : %zu bytes present (bytes %zu-%zu)\n",
               options_len, *offset + sizeof(struct tcphdr), *offset + header_len - 1);
    }

    size_t payload_start = *offset + header_len;
    size_t payload_available = frame_len > payload_start ? frame_len - payload_start : 0;
    if (upper_bound > 0 && payload_available > upper_bound) {
        payload_available = upper_bound;
    }

    detail.type = TRANSPORT_TCP;
    detail.src_port = src_port;
    detail.dst_port = dst_port;
    detail.header_length = header_len;
    detail.payload = frame + payload_start;
    detail.payload_length = payload_available;

    utils_print_layer_hexdump("TCP Header Bytes", frame + *offset, header_len);

    *offset += header_len;
    return detail;
}

static l4_detail_t print_udp_section(const u_char *frame, size_t frame_len, size_t *offset, size_t upper_bound) {
    l4_detail_t detail = {0};
    detail.type = TRANSPORT_NONE;

    printf("\nUDP Header (Layer 4)\n");

    size_t remaining = frame_len > *offset ? frame_len - *offset : 0;
    if (remaining < sizeof(struct udphdr)) {
        printf("  Truncated UDP header (captured %zu of %zu bytes)\n",
               remaining, sizeof(struct udphdr));
        return detail;
    }

    const struct udphdr *udp = (const struct udphdr *)(frame + *offset);
    uint16_t src_port = ntohs(udp->uh_sport);
    uint16_t dst_port = ntohs(udp->uh_dport);
    uint16_t length = ntohs(udp->uh_ulen);
    uint16_t checksum = ntohs(udp->uh_sum);

    const char *src_service = utils_service_name(src_port);
    const char *dst_service = utils_service_name(dst_port);
    bool src_known = src_service != NULL && strcmp(src_service, "Unknown") != 0;
    bool dst_known = dst_service != NULL && strcmp(dst_service, "Unknown") != 0;

    printf("  Source Port       : %u", src_port);
    if (src_known) {
        printf(" (%s)", src_service);
    }
    printf(" (bytes %zu-%zu)\n", *offset, *offset + 1);

    printf("  Destination Port  : %u", dst_port);
    if (dst_known) {
        printf(" (%s)", dst_service);
    }
    printf(" (bytes %zu-%zu)\n", *offset + 2, *offset + 3);
    printf("  Length            : %u bytes (bytes %zu-%zu)\n", length, *offset + 4, *offset + 5);
    printf("  Checksum          : 0x%04X (bytes %zu-%zu)\n", checksum, *offset + 6, *offset + 7);

    size_t payload_start = *offset + sizeof(struct udphdr);
    size_t payload_available = frame_len > payload_start ? frame_len - payload_start : 0;

    if (length >= sizeof(struct udphdr) && payload_available > length - sizeof(struct udphdr)) {
        payload_available = length - sizeof(struct udphdr);
    }
    if (upper_bound > 0 && payload_available > upper_bound) {
        payload_available = upper_bound;
    }

    detail.type = TRANSPORT_UDP;
    detail.src_port = src_port;
    detail.dst_port = dst_port;
    detail.header_length = sizeof(struct udphdr);
    detail.payload = frame + payload_start;
    detail.payload_length = payload_available;

    utils_print_layer_hexdump("UDP Header Bytes", frame + *offset, sizeof(struct udphdr));

    *offset += sizeof(struct udphdr);
    return detail;
}

static void print_payload_section(const l4_detail_t *l4, size_t payload_offset) {
    if (l4 == NULL || l4->type == TRANSPORT_NONE || l4->payload == NULL) {
        return;
    }

    uint16_t port_used = 0;
    const char *application = utils_identify_application(l4->src_port, l4->dst_port, &port_used);

    printf("\nApplication Data (Layer 5-7)\n");
    printf("  Identified Protocol : %s (port %u)\n", application, port_used);
    size_t payload_start = payload_offset + l4->header_length;
    size_t payload_end = payload_start;
    if (l4->payload_length > 0) {
        payload_end = payload_start + l4->payload_length - 1;
    }

    printf("  Payload Length      : %zu bytes (bytes %zu-%zu)\n",
           l4->payload_length, payload_start, payload_end);

    size_t preview = l4->payload_length;
    if (PAYLOAD_PREVIEW_BYTES > 0 && preview > PAYLOAD_PREVIEW_BYTES) {
        preview = PAYLOAD_PREVIEW_BYTES;
    }

    printf("  First %zu bytes of payload:\n", preview);
    if (preview == 0) {
        utils_hexdump(NULL, 0);
    } else {
        utils_hexdump(l4->payload, preview);
    }

    if (l4->payload_length > preview) {
        printf("  ... and %zu more bytes\n", l4->payload_length - preview);
    }
}
//############## LLM Generated Code Ends ################

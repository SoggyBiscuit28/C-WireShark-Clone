//############## LLM Generated Code Begins ##############
#define _DEFAULT_SOURCE

#include "decoder.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <sys/types.h>
#include <net/if_arp.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "utils.h"

layer3_result_t decoder_ipv4(const u_char *data, size_t length, char *summary_buffer, size_t summary_size) {
    layer3_result_t result = {0};
    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    char flags_buffer[32];

    if (length < sizeof(struct ip)) {
        printf("L3 (IPv4): Truncated header (captured %zu of %zu bytes)\n", length, sizeof(struct ip));
        return result;
    }

    const struct ip *ip_header = (const struct ip *)data;
    size_t header_len = (size_t)ip_header->ip_hl * 4;
    if (header_len < sizeof(struct ip) || header_len > length) {
        printf("L3 (IPv4): Invalid header length (%zu bytes)\n", header_len);
        return result;
    }

    if (inet_ntop(AF_INET, &ip_header->ip_src, src_ip, sizeof(src_ip)) == NULL) {
        snprintf(src_ip, sizeof(src_ip), "unknown");
    }
    if (inet_ntop(AF_INET, &ip_header->ip_dst, dst_ip, sizeof(dst_ip)) == NULL) {
        snprintf(dst_ip, sizeof(dst_ip), "unknown");
    }

    uint16_t total_length = ntohs(ip_header->ip_len);
    uint16_t identification = ntohs(ip_header->ip_id);
    uint16_t flags_fragment = ntohs(ip_header->ip_off);
    utils_format_ipv4_flags(flags_fragment, flags_buffer, sizeof(flags_buffer));

    printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %s (%u) | TTL: %u\n",
           src_ip, dst_ip, utils_protocol_to_string(ip_header->ip_p), ip_header->ip_p, ip_header->ip_ttl);
    printf("ID: 0x%04X | Total Length: %u | Header Length: %zu bytes | Flags: %s\n",
           identification, total_length, header_len, flags_buffer);

    if (summary_buffer != NULL && summary_size > 0) {
        snprintf(summary_buffer, summary_size,
                 "IPv4 | Src: %s | Dst: %s | Proto: %s (%u) | TTL: %u | ID: 0x%04X | Len: %u | Hdr: %zu | Flags: %s",
                 src_ip, dst_ip, utils_protocol_to_string(ip_header->ip_p), ip_header->ip_p, ip_header->ip_ttl,
                 identification, total_length, header_len, flags_buffer);
    }

    result.has_l4 = 1;
    result.protocol = ip_header->ip_p;
    result.l4_data = data + header_len;
    result.addr_version = 4;
    memcpy(result.src_ip, &ip_header->ip_src, sizeof(ip_header->ip_src));
    memcpy(result.dst_ip, &ip_header->ip_dst, sizeof(ip_header->ip_dst));
    if (length >= header_len) {
        result.l4_len = length - header_len;
    }
    if (total_length >= header_len) {
        size_t l4_total = (size_t)total_length - header_len;
        if (result.l4_len > l4_total) {
            result.l4_len = l4_total;
        }
    }

    result.header_length = header_len;
    result.layer_type = ETHERTYPE_IP;

    return result;
}

layer3_result_t decoder_ipv6(const u_char *data, size_t length, char *summary_buffer, size_t summary_size) {
    layer3_result_t result = {0};
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];

    if (length < sizeof(struct ip6_hdr)) {
        printf("L3 (IPv6): Truncated header (captured %zu of %zu bytes)\n", length, sizeof(struct ip6_hdr));
        return result;
    }

    const struct ip6_hdr *ip6_header = (const struct ip6_hdr *)data;
    uint32_t flow = ntohl(ip6_header->ip6_flow);
    uint8_t traffic_class = (uint8_t)((flow >> 20) & 0xFF);
    uint32_t flow_label = flow & 0xFFFFF;
    uint16_t payload_length = ntohs(ip6_header->ip6_plen);

    if (inet_ntop(AF_INET6, &ip6_header->ip6_src, src_ip, sizeof(src_ip)) == NULL) {
        snprintf(src_ip, sizeof(src_ip), "unknown");
    }
    if (inet_ntop(AF_INET6, &ip6_header->ip6_dst, dst_ip, sizeof(dst_ip)) == NULL) {
        snprintf(dst_ip, sizeof(dst_ip), "unknown");
    }

    printf("L3 (IPv6): Src IP: %s | Dst IP: %s | Next Header: %s (%u) | Hop Limit: %u\n",
           src_ip, dst_ip, utils_protocol_to_string(ip6_header->ip6_nxt), ip6_header->ip6_nxt, ip6_header->ip6_hlim);
    printf("Traffic Class: %u | Flow Label: 0x%05X | Payload Length: %u\n",
           traffic_class, flow_label, payload_length);

    if (summary_buffer != NULL && summary_size > 0) {
        snprintf(summary_buffer, summary_size,
                 "IPv6 | Src: %s | Dst: %s | Next: %s (%u) | Hop: %u | TC: %u | Flow: 0x%05X | Payload: %u",
                 src_ip, dst_ip, utils_protocol_to_string(ip6_header->ip6_nxt), ip6_header->ip6_nxt,
                 ip6_header->ip6_hlim, traffic_class, flow_label, payload_length);
    }

    result.has_l4 = 1;
    result.protocol = ip6_header->ip6_nxt;
    result.l4_data = data + sizeof(struct ip6_hdr);
    result.addr_version = 6;
    memcpy(result.src_ip, &ip6_header->ip6_src, sizeof(ip6_header->ip6_src));
    memcpy(result.dst_ip, &ip6_header->ip6_dst, sizeof(ip6_header->ip6_dst));
    if (length >= sizeof(struct ip6_hdr)) {
        result.l4_len = length - sizeof(struct ip6_hdr);
    }
    if (result.l4_len > payload_length) {
        result.l4_len = payload_length;
    }

    result.header_length = sizeof(struct ip6_hdr);
    result.layer_type = ETHERTYPE_IPV6;

    return result;
}

void decoder_arp(const u_char *data, size_t length, char *summary_buffer, size_t summary_size) {
    if (length < sizeof(struct ether_arp)) {
        printf("L3 (ARP): Truncated frame (captured %zu of %zu bytes)\n", length, sizeof(struct ether_arp));
        return;
    }

    const struct ether_arp *arp = (const struct ether_arp *)data;
    uint16_t op = ntohs(arp->ea_hdr.ar_op);
    char sender_mac[18];
    char target_mac[18];
    char sender_ip[INET_ADDRSTRLEN] = "unknown";
    char target_ip[INET_ADDRSTRLEN] = "unknown";

    utils_format_mac_addr(arp->arp_sha, sender_mac, sizeof(sender_mac));
    utils_format_mac_addr(arp->arp_tha, target_mac, sizeof(target_mac));

    if (arp->ea_hdr.ar_pro == htons(ETHERTYPE_IP) && arp->ea_hdr.ar_pln == 4) {
        if (inet_ntop(AF_INET, arp->arp_spa, sender_ip, sizeof(sender_ip)) == NULL) {
            snprintf(sender_ip, sizeof(sender_ip), "unknown");
        }
        if (inet_ntop(AF_INET, arp->arp_tpa, target_ip, sizeof(target_ip)) == NULL) {
            snprintf(target_ip, sizeof(target_ip), "unknown");
        }
    }

    printf("L3 (ARP): Operation: %s (%u) | Sender IP: %s | Target IP: %s\n",
           utils_arp_operation_to_string(op), op, sender_ip, target_ip);
    printf("Sender MAC: %s | Target MAC: %s\n", sender_mac, target_mac);
    printf("HW Type: %u | Proto Type: 0x%04X | HW Len: %u | Proto Len: %u\n",
           ntohs(arp->ea_hdr.ar_hrd), ntohs(arp->ea_hdr.ar_pro), arp->ea_hdr.ar_hln, arp->ea_hdr.ar_pln);

    if (summary_buffer != NULL && summary_size > 0) {
        snprintf(summary_buffer, summary_size,
                 "ARP | %s | Sender IP: %s (%s) | Target IP: %s (%s)",
                 utils_arp_operation_to_string(op), sender_ip, sender_mac, target_ip, target_mac);
    }
}

layer4_result_t decoder_tcp(const layer3_result_t *l3_info, const u_char *data, size_t length, char *summary_buffer, size_t summary_size) {
    layer4_result_t result = {0};
    char flags_buffer[64];

    if (length < sizeof(struct tcphdr)) {
        printf("L4 (TCP): Truncated header (captured %zu of %zu bytes)\n", length, sizeof(struct tcphdr));
        return result;
    }

    const struct tcphdr *tcp_header = (const struct tcphdr *)data;
    size_t header_len = (size_t)tcp_header->th_off * 4;
    if (header_len < sizeof(struct tcphdr) || header_len > length) {
        printf("L4 (TCP): Invalid header length (%zu bytes)\n", header_len);
        return result;
    }

    uint16_t src_port = ntohs(tcp_header->th_sport);
    uint16_t dst_port = ntohs(tcp_header->th_dport);
    uint32_t seq = ntohl(tcp_header->th_seq);
    uint32_t ack = ntohl(tcp_header->th_ack);
    uint16_t window = ntohs(tcp_header->th_win);
    uint16_t checksum = ntohs(tcp_header->th_sum);
    utils_format_tcp_flags(tcp_header->th_flags, flags_buffer, sizeof(flags_buffer));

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

    printf("L4 (TCP): Src Port: %u", src_port);
    if (src_service != NULL && strcmp(src_service, "Unknown") != 0) {
        printf(" (%s)", src_service);
    }
    printf(" | Dst Port: %u", dst_port);
    if (dst_service != NULL && strcmp(dst_service, "Unknown") != 0) {
        printf(" (%s)", dst_service);
    }
    printf(" | Seq: %s | Ack: %s | Flags: %s\n", seq_display, ack_display, flags_buffer);
    printf("Window: %u | Checksum: 0x%04X | Header Length: %zu bytes\n", window, checksum, header_len);

    if (summary_buffer != NULL && summary_size > 0) {
        char src_service_suffix[32] = {0};
        char dst_service_suffix[32] = {0};
        if (src_service != NULL && strcmp(src_service, "Unknown") != 0) {
            snprintf(src_service_suffix, sizeof(src_service_suffix), " (%s)", src_service);
        }
        if (dst_service != NULL && strcmp(dst_service, "Unknown") != 0) {
            snprintf(dst_service_suffix, sizeof(dst_service_suffix), " (%s)", dst_service);
        }
        snprintf(summary_buffer, summary_size,
                 "TCP | Src: %u%s | Dst: %u%s | Seq: %" PRIu32 " | Ack: %" PRIu32 " | Flags: %s | Win: %u",
                 src_port, src_service_suffix, dst_port, dst_service_suffix,
                 rel_seq_valid ? rel_seq : seq,
                 rel_ack_valid ? rel_ack : ack,
                 flags_buffer, window);
    }

    result.type = TRANSPORT_TCP;
    result.src_port = src_port;
    result.dst_port = dst_port;
    result.payload = data + header_len;
    result.payload_len = length - header_len;
    result.header_length = header_len;

    return result;
}

layer4_result_t decoder_udp(const u_char *data, size_t length, char *summary_buffer, size_t summary_size) {
    layer4_result_t result = {0};

    if (length < sizeof(struct udphdr)) {
        printf("L4 (UDP): Truncated header (captured %zu of %zu bytes)\n", length, sizeof(struct udphdr));
        return result;
    }

    const struct udphdr *udp_header = (const struct udphdr *)data;
    uint16_t src_port = ntohs(udp_header->uh_sport);
    uint16_t dst_port = ntohs(udp_header->uh_dport);
    uint16_t udp_length = ntohs(udp_header->uh_ulen);
    uint16_t checksum = ntohs(udp_header->uh_sum);

    const char *src_service = utils_service_name(src_port);
    const char *dst_service = utils_service_name(dst_port);

    printf("L4 (UDP): Src Port: %u", src_port);
    if (src_service != NULL && strcmp(src_service, "Unknown") != 0) {
        printf(" (%s)", src_service);
    }
    printf(" | Dst Port: %u", dst_port);
    if (dst_service != NULL && strcmp(dst_service, "Unknown") != 0) {
        printf(" (%s)", dst_service);
    }
    printf(" | Length: %u | Checksum: 0x%04X\n", udp_length, checksum);

    if (summary_buffer != NULL && summary_size > 0) {
        char src_service_suffix[32] = {0};
        char dst_service_suffix[32] = {0};
        if (src_service != NULL && strcmp(src_service, "Unknown") != 0) {
            snprintf(src_service_suffix, sizeof(src_service_suffix), " (%s)", src_service);
        }
        if (dst_service != NULL && strcmp(dst_service, "Unknown") != 0) {
            snprintf(dst_service_suffix, sizeof(dst_service_suffix), " (%s)", dst_service);
        }
        snprintf(summary_buffer, summary_size,
                 "UDP | Src: %u%s | Dst: %u%s | Length: %u | Checksum: 0x%04X",
                 src_port, src_service_suffix, dst_port, dst_service_suffix,
                 udp_length, checksum);
    }

    result.type = TRANSPORT_UDP;
    result.src_port = src_port;
    result.dst_port = dst_port;
    result.payload = data + sizeof(struct udphdr);
    if (length >= sizeof(struct udphdr)) {
        result.payload_len = length - sizeof(struct udphdr);
    }
    result.header_length = sizeof(struct udphdr);
    if (udp_length >= sizeof(struct udphdr)) {
        size_t udp_payload_len = (size_t)udp_length - sizeof(struct udphdr);
        if (result.payload_len > udp_payload_len) {
            result.payload_len = udp_payload_len;
        }
    }

    return result;
}

void decoder_print_payload_summary(const layer4_result_t *l4_result, char *summary_buffer, size_t summary_size, size_t preview_length) {
    if (l4_result == NULL || l4_result->type == TRANSPORT_NONE) {
        return;
    }

    uint16_t port_used = 0;
    const char *application = utils_identify_application(l4_result->src_port, l4_result->dst_port, &port_used);
    size_t to_dump = l4_result->payload_len;
    if (preview_length > 0 && to_dump > preview_length) {
        to_dump = preview_length;
    }

    printf("L7 (Payload): Identified as %s on port %u - %zu bytes\n", application, port_used, l4_result->payload_len);
    if (summary_buffer != NULL && summary_size > 0) {
        snprintf(summary_buffer, summary_size,
                 "%s | Port: %u | Payload bytes: %zu",
                 application, port_used, l4_result->payload_len);
    }
    printf("Data (first %zu bytes):\n", to_dump);
    if (to_dump == 0) {
        utils_hexdump(NULL, 0);
        return;
    }

    unsigned char *preview = (unsigned char *)malloc(to_dump);
    if (preview != NULL) {
        memcpy(preview, l4_result->payload, to_dump);
        utils_hexdump(preview, to_dump);
        free(preview);
    } else {
        utils_hexdump(l4_result->payload, to_dump);
    }
}
//############## LLM Generated Code Ends ################

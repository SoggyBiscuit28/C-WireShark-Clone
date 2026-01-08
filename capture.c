//############## LLM Generated Code Begins ##############
#define _DEFAULT_SOURCE

#include "capture.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <net/ethernet.h>

#include "constants.h"
#include "decoder.h"
#include "protocol.h"
#include "utils.h"

#ifndef CAPTURE_SNAPLEN
#define CAPTURE_SNAPLEN 65535
#endif

typedef struct {
    capture_session_t *session;
    unsigned long packet_counter;
} handler_context_t;

static pcap_t *g_active_handle = NULL;
static volatile sig_atomic_t g_capture_running = 0;
static volatile sig_atomic_t g_stop_requested = 0;
static capture_session_t g_last_session;

static void packet_handler(u_char *user, const struct pcap_pkthdr *header, const u_char *packet);
static void handle_sigint(int signum);

int capture_initialize(void) {
    capture_session_init(&g_last_session);
    utils_tcp_relative_reset();
    return 0;
}

int capture_install_signal_handler(void) {
    if (signal(SIGINT, handle_sigint) == SIG_ERR) {
        fprintf(stderr, "[C-Shark] Failed to set SIGINT handler.\n");
        return -1;
    }
    return 0;
}

const capture_session_t *capture_get_session(void) {
    return &g_last_session;
}

int capture_has_session_data(void) {
    return capture_session_has_packets(&g_last_session);
}

void capture_start(const char *interface_name, const char *filter_expression, const char *filter_description) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = NULL;
    int result = 0;
    struct bpf_program fp;
    int filter_active = 0;
    handler_context_t context = {0};
    bpf_u_int32 net = 0;
    bpf_u_int32 mask = PCAP_NETMASK_UNKNOWN;

    printf("\n[C-Shark] Preparing to sniff on '%s'...\n", interface_name);

    utils_tcp_relative_reset();

    handle = pcap_open_live(interface_name, CAPTURE_SNAPLEN, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "[C-Shark] Unable to open interface '%s': %s\n", interface_name, errbuf);
        return;
    }

    if (filter_expression != NULL && filter_expression[0] != '\0') {
        if (pcap_lookupnet(interface_name, &net, &mask, errbuf) == -1) {
            fprintf(stderr, "[C-Shark] Warning: could not determine netmask for %s (%s). Using default mask.\n", interface_name, errbuf);
            mask = PCAP_NETMASK_UNKNOWN;
        }

        if (pcap_compile(handle, &fp, filter_expression, 1, mask) == -1) {
            fprintf(stderr, "[C-Shark] Unable to compile filter '%s': %s\n", filter_expression, pcap_geterr(handle));
            pcap_close(handle);
            return;
        }

        if (pcap_setfilter(handle, &fp) == -1) {
            fprintf(stderr, "[C-Shark] Unable to apply filter '%s': %s\n", filter_expression, pcap_geterr(handle));
            pcap_freecode(&fp);
            pcap_close(handle);
            return;
        }

        pcap_freecode(&fp);
        filter_active = 1;
    }

    capture_session_begin(&g_last_session, interface_name, filter_description);

    g_active_handle = handle;
    g_capture_running = 1;
    g_stop_requested = 0;

    context.session = &g_last_session;
    context.packet_counter = 0;

    if (filter_active) {
        printf("[C-Shark] Capture started with filter '%s'. Press Ctrl+C to stop.\n",
               capture_session_filter(&g_last_session));
    } else {
        printf("[C-Shark] Capture started (no filter). Press Ctrl+C to stop.\n");
    }
    fflush(stdout);

    result = pcap_loop(handle, -1, packet_handler, (u_char *)&context);
    if (result == -1) {
        fprintf(stderr, "[C-Shark] Error while capturing packets: %s\n", pcap_geterr(handle));
    }

    printf("\n[C-Shark] Capture finished. %lu packet(s) processed.\n", context.packet_counter);

    capture_session_end(&g_last_session);
    pcap_close(handle);
    g_active_handle = NULL;
    g_capture_running = 0;
    g_stop_requested = 0;
}

static void packet_handler(u_char *user, const struct pcap_pkthdr *header, const u_char *packet) {
    handler_context_t *context = (handler_context_t *)user;
    char timestamp[SESSION_TEXT_TIMESTAMP] = {0};
    size_t offset = 0;
    size_t remaining = header->caplen;
    packet_summary_t summary = {0};

    if (g_stop_requested) {
        return;
    }

    if (context != NULL) {
        context->packet_counter++;
    }
    unsigned long packet_id = context != NULL ? context->packet_counter : 0;

    utils_format_timestamp(&header->ts, timestamp, sizeof(timestamp));

    strncpy(summary.timestamp, timestamp, sizeof(summary.timestamp) - 1);
    summary.timestamp[sizeof(summary.timestamp) - 1] = '\0';

    printf("\n-----------------------------------------\n");
    printf("Packet #%lu | Timestamp: %s | Length: %u bytes\n", packet_id, timestamp, header->caplen);
    if (header->caplen < header->len) {
        printf("[C-Shark] Warning: frame truncated by snap length (captured %u of %u bytes).\n",
               header->caplen, header->len);
    }

    if (remaining < sizeof(struct ether_header)) {
        printf("L2 (Ethernet): Frame too short for Ethernet header (%zu bytes captured)\n", remaining);
        fflush(stdout);
        return;
    }

    const struct ether_header *eth_header = (const struct ether_header *)(packet + offset);
    char src_mac[18];
    char dst_mac[18];
    utils_format_mac_addr(eth_header->ether_shost, src_mac, sizeof(src_mac));
    utils_format_mac_addr(eth_header->ether_dhost, dst_mac, sizeof(dst_mac));
    uint16_t ether_type = ntohs(eth_header->ether_type);

    offset += sizeof(struct ether_header);
    remaining -= sizeof(struct ether_header);

    uint16_t vlan_id = 0;
    int has_vlan = 0;
    if (ether_type == ETHERTYPE_VLAN || ether_type == ETHERTYPE_QINQ) {
        if (remaining < sizeof(vlan_header_t)) {
            printf("L2 (Ethernet): VLAN tag truncated (captured %zu of %zu bytes)\n", remaining, sizeof(vlan_header_t));
            fflush(stdout);
            return;
        }
        const vlan_header_t *vlan = (const vlan_header_t *)(packet + offset);
        vlan_id = ntohs(vlan->tci) & 0x0FFF;
        ether_type = ntohs(vlan->encapsulated_type);
        offset += sizeof(vlan_header_t);
        remaining -= sizeof(vlan_header_t);
        has_vlan = 1;
    }

    snprintf(summary.l2, sizeof(summary.l2),
             "Src MAC: %s | Dst MAC: %s | EtherType: %s (0x%04X)",
             src_mac, dst_mac, utils_ethertype_to_string(ether_type), ether_type);
    if (has_vlan) {
        char vlan_info[48];
        snprintf(vlan_info, sizeof(vlan_info), " | VLAN ID: %u", vlan_id);
        strncat(summary.l2, vlan_info, sizeof(summary.l2) - strlen(summary.l2) - 1);
    }

    printf("L2 (Ethernet): Src MAC: %s | Dst MAC: %s | EtherType: %s (0x%04X)",
           src_mac, dst_mac, utils_ethertype_to_string(ether_type), ether_type);
    if (has_vlan) {
        printf(" | VLAN ID: %u", vlan_id);
    }
    printf("\n");

    layer3_result_t l3 = {0};
    layer4_result_t l4 = {0};
    char l3_summary[SESSION_TEXT_MEDIUM] = {0};
    char l4_summary[SESSION_TEXT_MEDIUM] = {0};
    char l7_summary[SESSION_TEXT_MEDIUM] = {0};

    switch (ether_type) {
    case ETHERTYPE_IP:
        l3 = decoder_ipv4(packet + offset, remaining, l3_summary, sizeof(l3_summary));
        break;
    case ETHERTYPE_IPV6:
        l3 = decoder_ipv6(packet + offset, remaining, l3_summary, sizeof(l3_summary));
        break;
    case ETHERTYPE_ARP:
        decoder_arp(packet + offset, remaining, l3_summary, sizeof(l3_summary));
        break;
    default:
        printf("L3: Unsupported EtherType 0x%04X\n", ether_type);
        break;
    }

    if (l3.has_l4 && l3.l4_len > 0) {
        switch (l3.protocol) {
        case IPPROTO_TCP:
            l4 = decoder_tcp(&l3, l3.l4_data, l3.l4_len, l4_summary, sizeof(l4_summary));
            break;
        case IPPROTO_UDP:
            l4 = decoder_udp(l3.l4_data, l3.l4_len, l4_summary, sizeof(l4_summary));
            break;
        default:
            printf("L4: Unsupported transport protocol %s (%u)\n", utils_protocol_to_string(l3.protocol), l3.protocol);
            break;
        }
    }

    if (l4.type != TRANSPORT_NONE) {
        decoder_print_payload_summary(&l4, l7_summary, sizeof(l7_summary), PAYLOAD_PREVIEW_BYTES);
    }

    strncpy(summary.l3, l3_summary, sizeof(summary.l3) - 1);
    summary.l3[sizeof(summary.l3) - 1] = '\0';
    strncpy(summary.l4, l4_summary, sizeof(summary.l4) - 1);
    summary.l4[sizeof(summary.l4) - 1] = '\0';
    strncpy(summary.l7, l7_summary, sizeof(summary.l7) - 1);
    summary.l7[sizeof(summary.l7) - 1] = '\0';

    if (context != NULL && context->session != NULL) {
        if (capture_session_store(context->session, packet_id, header, packet, &summary) != 0) {
            /* storage failure already reported */
        }
    }

    fflush(stdout);
}

static void handle_sigint(int signum) {
    (void)signum;
    if (g_capture_running && g_active_handle != NULL) {
        g_stop_requested = 1;
        const char message[] = "\n[C-Shark] Ctrl+C detected. Stopping capture...\n";
        (void)write(STDOUT_FILENO, message, sizeof(message) - 1);
        pcap_breakloop(g_active_handle);
    } else {
        const char message[] = "\n[C-Shark] Ctrl+C ignored. Use the menu or Ctrl+D to exit.\n";
        (void)write(STDOUT_FILENO, message, sizeof(message) - 1);
    }
}
//############## LLM Generated Code Ends ################

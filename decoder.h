//############## LLM Generated Code Begins ##############
#ifndef CSHARK_DECODER_H
#define CSHARK_DECODER_H

#include <sys/types.h>
#include <pcap/pcap-inttypes.h>
#include <pcap/pcap.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    TRANSPORT_NONE = 0,
    TRANSPORT_TCP,
    TRANSPORT_UDP
} transport_type_t;

typedef struct {
    int has_l4;
    uint8_t protocol;
    const u_char *l4_data;
    size_t l4_len;
    size_t header_length;
    uint16_t layer_type;
    uint8_t addr_version;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
} layer3_result_t;

typedef struct {
    transport_type_t type;
    uint16_t src_port;
    uint16_t dst_port;
    const u_char *payload;
    size_t payload_len;
    size_t header_length;
} layer4_result_t;

layer3_result_t decoder_ipv4(const u_char *data, size_t length, char *summary_buffer, size_t summary_size);
layer3_result_t decoder_ipv6(const u_char *data, size_t length, char *summary_buffer, size_t summary_size);
void decoder_arp(const u_char *data, size_t length, char *summary_buffer, size_t summary_size);
layer4_result_t decoder_tcp(const layer3_result_t *l3_info, const u_char *data, size_t length, char *summary_buffer, size_t summary_size);
layer4_result_t decoder_udp(const u_char *data, size_t length, char *summary_buffer, size_t summary_size);
void decoder_print_payload_summary(const layer4_result_t *l4_result, char *summary_buffer, size_t summary_size, size_t preview_length);

#endif /* CSHARK_DECODER_H */
//############## LLM Generated Code Ends ################

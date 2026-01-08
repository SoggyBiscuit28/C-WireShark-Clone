//############## LLM Generated Code Begins ##############
#ifndef CSHARK_UTILS_H
#define CSHARK_UTILS_H

#include <sys/types.h>
#include <pcap/pcap-inttypes.h>
#include <pcap/pcap.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/time.h>

void utils_format_mac_addr(const u_char *addr, char *buffer, size_t length);
const char *utils_ethertype_to_string(uint16_t value);
const char *utils_protocol_to_string(uint8_t proto);
const char *utils_service_name(uint16_t port);
const char *utils_identify_application(uint16_t src_port, uint16_t dst_port, uint16_t *port_used);
const char *utils_arp_operation_to_string(uint16_t op);
void utils_format_ipv4_flags(uint16_t flags_fragment, char *buffer, size_t length);
void utils_format_tcp_flags(uint8_t flags, char *buffer, size_t length);
void utils_hexdump(const u_char *data, size_t length);
void utils_print_layer_hexdump(const char *label, const u_char *data, size_t length);
void utils_print_full_hexdump(const u_char *data, size_t length);
void utils_format_timestamp(const struct timeval *ts, char *buffer, size_t length);
void utils_tcp_relative_reset(void);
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
                                int *has_relative_ack);

#endif /* CSHARK_UTILS_H */
//############## LLM Generated Code Ends ################

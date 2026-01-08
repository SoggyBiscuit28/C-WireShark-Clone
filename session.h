//############## LLM Generated Code Begins ##############
#ifndef CSHARK_SESSION_H
#define CSHARK_SESSION_H

#include <sys/types.h>
#include <pcap/pcap-inttypes.h>
#include <pcap.h>
#include <stddef.h>

#define MAX_PACKETS 10000
#define SESSION_TEXT_SMALL 160
#define SESSION_TEXT_MEDIUM 256
#define SESSION_TEXT_TIMESTAMP 64

typedef struct {
    char timestamp[SESSION_TEXT_TIMESTAMP];
    char l2[SESSION_TEXT_SMALL];
    char l3[SESSION_TEXT_MEDIUM];
    char l4[SESSION_TEXT_MEDIUM];
    char l7[SESSION_TEXT_MEDIUM];
} packet_summary_t;

typedef struct {
    unsigned long id;
    struct timeval ts;
    bpf_u_int32 captured_length;
    bpf_u_int32 original_length;
    unsigned char *data;
    size_t data_length;
    packet_summary_t summary;
} stored_packet_t;

typedef struct {
    stored_packet_t packets[MAX_PACKETS];
    size_t count;
    char interface_name[PCAP_BUF_SIZE];
    char filter_description[SESSION_TEXT_SMALL];
    int is_active;
} capture_session_t;

void capture_session_init(capture_session_t *session);
void capture_session_reset(capture_session_t *session);
void capture_session_begin(capture_session_t *session, const char *interface_name, const char *filter_description);
void capture_session_end(capture_session_t *session);
int capture_session_store(capture_session_t *session, unsigned long id, const struct pcap_pkthdr *header, const unsigned char *packet, const packet_summary_t *summary);
size_t capture_session_count(const capture_session_t *session);
int capture_session_has_packets(const capture_session_t *session);
const stored_packet_t *capture_session_get(const capture_session_t *session, size_t index);
const char *capture_session_interface(const capture_session_t *session);
const char *capture_session_filter(const capture_session_t *session);

#endif /* CSHARK_SESSION_H */
//############## LLM Generated Code Ends ################

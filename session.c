//############## LLM Generated Code Begins ##############
#define _DEFAULT_SOURCE

#include "session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void clear_packet(stored_packet_t *packet) {
    if (packet == NULL) {
        return;
    }
    if (packet->data != NULL) {
        free(packet->data);
        packet->data = NULL;
    }
    packet->data_length = 0;
}

void capture_session_init(capture_session_t *session) {
    if (session == NULL) {
        return;
    }
    memset(session, 0, sizeof(*session));
    session->interface_name[0] = '\0';
    session->filter_description[0] = '\0';
    session->is_active = 0;
}

void capture_session_reset(capture_session_t *session) {
    if (session == NULL) {
        return;
    }

    for (size_t i = 0; i < session->count; ++i) {
        clear_packet(&session->packets[i]);
    }

    session->count = 0;
    session->interface_name[0] = '\0';
    session->filter_description[0] = '\0';
    session->is_active = 0;
}

void capture_session_begin(capture_session_t *session, const char *interface_name, const char *filter_description) {
    if (session == NULL) {
        return;
    }

    capture_session_reset(session);

    if (interface_name != NULL) {
        strncpy(session->interface_name, interface_name, sizeof(session->interface_name) - 1);
        session->interface_name[sizeof(session->interface_name) - 1] = '\0';
    }

    if (filter_description != NULL && filter_description[0] != '\0') {
        strncpy(session->filter_description, filter_description, sizeof(session->filter_description) - 1);
        session->filter_description[sizeof(session->filter_description) - 1] = '\0';
    } else {
        strncpy(session->filter_description, "All traffic", sizeof(session->filter_description) - 1);
        session->filter_description[sizeof(session->filter_description) - 1] = '\0';
    }

    session->is_active = 1;
}

void capture_session_end(capture_session_t *session) {
    if (session == NULL) {
        return;
    }
    session->is_active = 0;
}

static void copy_summary_field(char *dest, size_t dest_size, const char *src) {
    if (dest == NULL || dest_size == 0) {
        return;
    }
    if (src == NULL) {
        dest[0] = '\0';
        return;
    }
    strncpy(dest, src, dest_size - 1);
    dest[dest_size - 1] = '\0';
}

int capture_session_store(capture_session_t *session,
                          unsigned long id,
                          const struct pcap_pkthdr *header,
                          const unsigned char *packet,
                          const packet_summary_t *summary) {
    if (session == NULL || header == NULL || packet == NULL) {
        return -1;
    }

    if (session->count >= MAX_PACKETS) {
        fprintf(stderr, "[C-Shark] Session storage full (%d packets). Dropping further packets.\n", MAX_PACKETS);
        return -1;
    }

    stored_packet_t *slot = &session->packets[session->count];
    memset(slot, 0, sizeof(*slot));

    slot->data = (unsigned char *)malloc(header->caplen);
    if (slot->data == NULL) {
        fprintf(stderr, "[C-Shark] Unable to allocate memory for captured packet.\n");
        return -1;
    }

    memcpy(slot->data, packet, header->caplen);
    slot->data_length = header->caplen;
    slot->id = id;
    slot->ts = header->ts;
    slot->captured_length = header->caplen;
    slot->original_length = header->len;

    if (summary != NULL) {
        copy_summary_field(slot->summary.timestamp, sizeof(slot->summary.timestamp), summary->timestamp);
        copy_summary_field(slot->summary.l2, sizeof(slot->summary.l2), summary->l2);
        copy_summary_field(slot->summary.l3, sizeof(slot->summary.l3), summary->l3);
        copy_summary_field(slot->summary.l4, sizeof(slot->summary.l4), summary->l4);
        copy_summary_field(slot->summary.l7, sizeof(slot->summary.l7), summary->l7);
    } else {
        slot->summary.timestamp[0] = '\0';
        slot->summary.l2[0] = '\0';
        slot->summary.l3[0] = '\0';
        slot->summary.l4[0] = '\0';
        slot->summary.l7[0] = '\0';
    }

    session->count++;
    return 0;
}

size_t capture_session_count(const capture_session_t *session) {
    if (session == NULL) {
        return 0;
    }
    return session->count;
}

int capture_session_has_packets(const capture_session_t *session) {
    return session != NULL && session->count > 0;
}

const stored_packet_t *capture_session_get(const capture_session_t *session, size_t index) {
    if (session == NULL || index >= session->count) {
        return NULL;
    }
    return &session->packets[index];
}

const char *capture_session_interface(const capture_session_t *session) {
    if (session == NULL || session->interface_name[0] == '\0') {
        return "unknown";
    }
    return session->interface_name;
}

const char *capture_session_filter(const capture_session_t *session) {
    if (session == NULL || session->filter_description[0] == '\0') {
        return "All traffic";
    }
    return session->filter_description;
}
//############## LLM Generated Code Ends ################

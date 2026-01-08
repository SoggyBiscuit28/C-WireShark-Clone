//############## LLM Generated Code Begins ##############
#ifndef CSHARK_CAPTURE_H
#define CSHARK_CAPTURE_H

#include <sys/types.h>
#include <pcap/pcap-inttypes.h>
#include <pcap/pcap.h>

#include "session.h"

int capture_initialize(void);
int capture_install_signal_handler(void);
void capture_start(const char *interface_name, const char *filter_expression, const char *filter_description);
const capture_session_t *capture_get_session(void);
int capture_has_session_data(void);

#endif /* CSHARK_CAPTURE_H */
//############## LLM Generated Code Ends ################

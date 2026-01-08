//############## LLM Generated Code Begins ##############
#define _DEFAULT_SOURCE

#include <sys/types.h>
#include <pcap/pcap-inttypes.h>
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>

#include "capture.h"
#include "menu.h"
#include "ui.h"

int main(void) {
    char interface_name[PCAP_BUF_SIZE] = {0};

    if (capture_initialize() != 0) {
        return EXIT_FAILURE;
    }

    if (capture_install_signal_handler() != 0) {
        return EXIT_FAILURE;
    }

    ui_print_banner();

    if (ui_select_interface(interface_name) != 0) {
        return EXIT_FAILURE;
    }

    menu_run(interface_name);
    return EXIT_SUCCESS;
}
//############## LLM Generated Code Ends ################

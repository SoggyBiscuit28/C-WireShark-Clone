//############## LLM Generated Code Begins ##############
#define _DEFAULT_SOURCE

#include "ui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "constants.h"

static void free_interface_list(pcap_if_t *alldevs) {
    if (alldevs != NULL) {
        pcap_freealldevs(alldevs);
    }
}

void ui_print_banner(void) {
    printf("[C-Shark] The Command-Line Packet Predator\n");
    printf("==============================================\n");
}

int ui_select_interface(char interface_name[PCAP_BUF_SIZE]) {
    pcap_if_t *alldevs = NULL;
    pcap_if_t *dev = NULL;
    char errbuf[PCAP_ERRBUF_SIZE];
    int index = 0;
    int choice = -1;
    char input[MAX_USER_INPUT];

    printf("\n[C-Shark] Searching for available interfaces... ");
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        printf("Failed!\n");
        fprintf(stderr, "[C-Shark] pcap_findalldevs error: %s\n", errbuf);
        return -1;
    }

    if (alldevs == NULL) {
        printf("None found.\n");
        fprintf(stderr, "[C-Shark] No interfaces available.\n");
        return -1;
    }

    printf("Found!\n\n");
    for (dev = alldevs; dev != NULL; dev = dev->next) {
        ++index;
        printf("%d. %s", index, dev->name);
        if (dev->description != NULL) {
            printf(" (%s)", dev->description);
        }
        printf("\n");
    }

    if (index == 0) {
        fprintf(stderr, "[C-Shark] No interfaces discovered.\n");
        free_interface_list(alldevs);
        return -1;
    }

    while (1) {
        printf("\nSelect an interface to sniff (1-%d): ", index);
        fflush(stdout);
        if (fgets(input, sizeof(input), stdin) == NULL) {
            printf("\n[C-Shark] Ctrl+D detected. Exiting...\n");
            free_interface_list(alldevs);
            exit(0);
        }
        choice = atoi(input);
        if (choice >= 1 && choice <= index) {
            break;
        }
        printf("[C-Shark] Invalid selection. Please try again.\n");
    }

    int current_index = 1;
    for (dev = alldevs; dev != NULL; dev = dev->next) {
        if (current_index == choice) {
            strncpy(interface_name, dev->name, PCAP_BUF_SIZE - 1);
            interface_name[PCAP_BUF_SIZE - 1] = '\0';
            break;
        }
        ++current_index;
    }

    free_interface_list(alldevs);
    return 0;
}
//############## LLM Generated Code Ends ################

//############## LLM Generated Code Begins ##############
#include "filters.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *label;
    const char *expression;
} filter_definition_t;

int prompt_capture_filter(char *filter_expr, size_t expr_len, char *description, size_t desc_len) {
    static const filter_definition_t filters[] = {
        {"HTTP (tcp port 80)", "tcp port 80"},
        {"HTTPS (tcp port 443)", "tcp port 443"},
        {"DNS (tcp/udp port 53)", "udp port 53 or tcp port 53"},
        {"ARP", "arp"},
        {"TCP", "tcp"},
        {"UDP", "udp"},
    };

    char input[32];

    if (filter_expr == NULL || expr_len == 0 || description == NULL || desc_len == 0) {
        return -1;
    }

    while (1) {
        printf("\n[C-Shark] Select a capture filter:\n");
        for (size_t i = 0; i < sizeof(filters) / sizeof(filters[0]); ++i) {
            printf("%zu. %s\n", i + 1, filters[i].label);
        }
        printf("%zu. Back to main menu\n", (sizeof(filters) / sizeof(filters[0])) + 1);
        printf("Choice (1-%zu): ", (sizeof(filters) / sizeof(filters[0])) + 1);
        fflush(stdout);

        if (fgets(input, sizeof(input), stdin) == NULL) {
            printf("\n[C-Shark] Ctrl+D detected. Exiting...\n");
            exit(0);
        }

        if (input[0] == '\n') {
            printf("[C-Shark] Please enter a choice.\n");
            continue;
        }

        int selection = atoi(input);
        if (selection < 1 || selection > (int)(sizeof(filters) / sizeof(filters[0]) + 1)) {
            printf("[C-Shark] Invalid selection. Try again.\n");
            continue;
        }

        if (selection == (int)(sizeof(filters) / sizeof(filters[0]) + 1)) {
            return 0; /* user chose to go back */
        }

        const filter_definition_t *chosen = &filters[selection - 1];
        strncpy(filter_expr, chosen->expression, expr_len - 1);
        filter_expr[expr_len - 1] = '\0';
        strncpy(description, chosen->label, desc_len - 1);
        description[desc_len - 1] = '\0';
        return 1;
    }
}
//############## LLM Generated Code Ends ################

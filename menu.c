//############## LLM Generated Code Begins ##############
#define _DEFAULT_SOURCE

#include "menu.h"

#include <stdio.h>
#include <stdlib.h>

#include "capture.h"
#include "constants.h"
#include "filters.h"
#include "inspection.h"
#include "session.h"

void menu_run(const char *interface_name) {
    char input[MAX_USER_INPUT];

    while (1) {
        printf("\n[C-Shark] Interface '%s' selected. What's next?\n", interface_name);
        printf("1. Start Sniffing (All Packets)\n");
        printf("2. Start Sniffing (With Filters)\n");
        printf("3. Inspect Last Session\n");
        printf("4. Exit C-Shark\n");
        printf("Select an option (1-4): ");
        fflush(stdout);

        if (fgets(input, sizeof(input), stdin) == NULL) {
            printf("\n[C-Shark] Ctrl+D detected. Exiting...\n");
            return;
        }

        if (input[0] == '\n') {
            printf("[C-Shark] Please select a menu option.\n");
            continue;
        }

        switch (input[0]) {
        case '1':
            capture_start(interface_name, NULL, NULL);
            break;
        case '2':
        {
            char filter_expr[128];
            char filter_desc[SESSION_TEXT_SMALL];
            int filter_result = prompt_capture_filter(filter_expr, sizeof(filter_expr), filter_desc, sizeof(filter_desc));
            if (filter_result > 0) {
                capture_start(interface_name, filter_expr, filter_desc);
            } else if (filter_result == 0) {
                printf("[C-Shark] Filter selection cancelled. Returning to menu.\n");
            } else {
                printf("[C-Shark] Unable to select filter. Returning to menu.\n");
            }
            break;
        }
        case '3':
            inspection_show_last_session(capture_get_session());
            break;
        case '4':
            printf("[C-Shark] Exiting. Stay stealthy!\n");
            return;
        default:
            printf("[C-Shark] Invalid menu option. Try again.\n");
            break;
        }
    }
}
//############## LLM Generated Code Ends ################

#include "kira_scene_veil.h"

#include <stdio.h>

int main(void) {
    if (kira_scene_veil_selftest() != 0) {
        fprintf(stderr, "test_scene_veil: selftest failed\n");
        return 1;
    }
    uint32_t fb[16];
    for (size_t i = 0; i < 16u; ++i) {
        fb[i] = 0xFFF0F0F0u;
    }
    /* Oversized rect must clip cleanly without OOB */
    kira_scene_veil_apply_rect(fb, 4u, 4u, 2u, 2u, 100u, 100u, KIRA_VEIL_FROSTED_GLASS, 0xFF101820u);
    if (fb[0] != 0xFFF0F0F0u || fb[10] == 0xFFF0F0F0u || fb[15] == 0xFFF0F0F0u) {
        fprintf(stderr, "test_scene_veil: frosted clip failed\n");
        return 2;
    }
    printf("test_scene_veil: PASS (frosted + solid + screencopy + clip)\n");
    return 0;
}

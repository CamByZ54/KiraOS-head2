/*
 * test_audio.c — Unit & Integration Tests for KiraOS v0.5.0 Audio & Mixer Subsystem
 */
#define _POSIX_C_SOURCE 200809L

#include "kira_audio.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static int tests_run = 0;
static int tests_passed = 0;

#define RUN_TEST(fn) do { \
    tests_run++; \
    fn(); \
    tests_passed++; \
    printf("[PASS] %s\n", #fn); \
} while (0)

static int create_unix_socket(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    (void)unlink(path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    assert(fp != NULL);
    fputs(content, fp);
    fclose(fp);
}

static void test_live_system_probe(void) {
    kira_audio_mixer_t mixer;
    assert(kira_audio_init(&mixer) == 0);
    assert(kira_audio_get_volume(&mixer) == KIRA_AUDIO_DEFAULT_VOLUME);
    assert(!kira_audio_is_muted(&mixer));

    kira_audio_status_t st;
    assert(kira_audio_get_status(&mixer, &st) == 0);
    assert(st.master_volume == KIRA_AUDIO_DEFAULT_VOLUME);
    assert(st.muted == false);
    assert(st.card_count <= KIRA_AUDIO_MAX_CARDS);

    const char *bname = kira_audio_backend_name(st.active_backend);
    assert(bname != NULL && bname[0] != '\0');

    char summary[256];
    assert(kira_audio_format_status(&mixer, summary, sizeof(summary)) == 0);
    assert(strstr(summary, "backend=") != NULL);
    assert(strstr(summary, "vol=75%") != NULL);
    printf("       live status: %s\n", summary);
}

static void test_parse_proc_asound_cards(void) {
    const char *sample =
        " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n"
        "                      HDA Intel PCH at 0xf7120000 irq 130\n"
        " 1 [NVidia         ]: HDA-Intel - HDA NVidia\n"
        "                      HDA NVidia at 0xf6080000 irq 17\n"
        " 2 [USB            ]: USB-Audio - KiraOS Studio DAC\n"
        "                      KiraOS Audio Labs Studio DAC at usb-0000:00:14.0-2\n";

    kira_audio_card_t cards[KIRA_AUDIO_MAX_CARDS];
    size_t n = kira_audio_parse_proc_cards(sample, cards, KIRA_AUDIO_MAX_CARDS);
    assert(n == 3);

    assert(cards[0].index == 0);
    assert(strcmp(cards[0].id, "PCH") == 0);
    assert(strcmp(cards[0].short_name, "HDA-Intel - HDA Intel PCH") == 0);
    assert(strcmp(cards[0].long_name, "HDA Intel PCH at 0xf7120000 irq 130") == 0);

    assert(cards[1].index == 1);
    assert(strcmp(cards[1].id, "NVidia") == 0);

    assert(cards[2].index == 2);
    assert(strcmp(cards[2].id, "USB") == 0);
    assert(strcmp(cards[2].short_name, "USB-Audio - KiraOS Studio DAC") == 0);

    /* Empty / no soundcards case */
    const char *empty = "--- no soundcards ---\n";
    assert(kira_audio_parse_proc_cards(empty, cards, KIRA_AUDIO_MAX_CARDS) == 0);
    assert(kira_audio_parse_proc_cards(NULL, cards, KIRA_AUDIO_MAX_CARDS) == 0);
}

static void test_synthetic_hardware_and_daemon_probe(void) {
    char tmp_template[] = "/tmp/kira_audio_test_XXXXXX";
    char *root = mkdtemp(tmp_template);
    assert(root != NULL);

    char cards_file[256];
    char snd_dir[256];
    char rt_dir[256];
    char pulse_dir[256];
    char pw_sock[512];
    char pa_sock[512];
    char node_path[512];

    snprintf(cards_file, sizeof(cards_file), "%s/cards", root);
    snprintf(snd_dir, sizeof(snd_dir), "%s/snd", root);
    snprintf(rt_dir, sizeof(rt_dir), "%s/runtime", root);
    snprintf(pulse_dir, sizeof(pulse_dir), "%s/runtime/pulse", root);
    snprintf(pw_sock, sizeof(pw_sock), "%s/pipewire-0", rt_dir);
    snprintf(pa_sock, sizeof(pa_sock), "%s/native", pulse_dir);

    assert(mkdir(snd_dir, 0700) == 0);
    assert(mkdir(rt_dir, 0700) == 0);
    assert(mkdir(pulse_dir, 0700) == 0);

    write_text_file(cards_file,
        " 0 [VirtIO         ]: VirtIO - VirtIO Sound\n"
        "                      VirtIO Sound Device\n");

    const char *nodes[] = { "controlC0", "pcmC0D0p", "pcmC0D0c", "timer" };
    for (size_t i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
        snprintf(node_path, sizeof(node_path), "%s/%s", snd_dir, nodes[i]);
        write_text_file(node_path, "");
    }

    kira_audio_mixer_t mixer;
    assert(kira_audio_init(&mixer) == 0);

    /* 1. ALSA-only detection */
    assert(kira_audio_probe_paths(&mixer, cards_file, snd_dir, rt_dir) == 0);
    assert(mixer.status.proc_asound_available == true);
    assert(mixer.status.card_count == 1);
    assert(strcmp(mixer.status.cards[0].id, "VirtIO") == 0);
    assert(mixer.status.dev_snd.dev_snd_present == true);
    assert(mixer.status.dev_snd.total_nodes == 4);
    assert(mixer.status.dev_snd.control_nodes == 1);
    assert(mixer.status.dev_snd.playback_nodes == 1);
    assert(mixer.status.dev_snd.capture_nodes == 1);
    assert(mixer.status.pipewire_socket_found == false);
    assert(mixer.status.pulseaudio_socket_found == false);
    assert(mixer.status.active_backend == KIRA_AUDIO_BACKEND_ALSA);

    /* 2. PulseAudio socket detection */
    int pa_fd = create_unix_socket(pa_sock);
    assert(pa_fd >= 0);
    assert(kira_audio_probe_paths(&mixer, cards_file, snd_dir, rt_dir) == 0);
    assert(mixer.status.pulseaudio_socket_found == true);
    assert(strcmp(mixer.status.pulseaudio_socket_path, pa_sock) == 0);
    assert(mixer.status.active_backend == KIRA_AUDIO_BACKEND_PULSEAUDIO);

    /* 3. PipeWire socket takes precedence over PulseAudio */
    int pw_fd = create_unix_socket(pw_sock);
    assert(pw_fd >= 0);
    assert(kira_audio_probe_paths(&mixer, cards_file, snd_dir, rt_dir) == 0);
    assert(mixer.status.pipewire_socket_found == true);
    assert(strcmp(mixer.status.pipewire_socket_path, pw_sock) == 0);
    assert(mixer.status.pulseaudio_socket_found == true);
    assert(mixer.status.active_backend == KIRA_AUDIO_BACKEND_PIPEWIRE);

    /* Cleanup temp files */
    close(pw_fd);
    close(pa_fd);
    unlink(pw_sock);
    unlink(pa_sock);
    for (size_t i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
        snprintf(node_path, sizeof(node_path), "%s/%s", snd_dir, nodes[i]);
        unlink(node_path);
    }
    unlink(cards_file);
    rmdir(pulse_dir);
    rmdir(rt_dir);
    rmdir(snd_dir);
    rmdir(root);
}

static void test_volume_and_mute_controls(void) {
    kira_audio_mixer_t mixer;
    assert(kira_audio_init(&mixer) == 0);

    assert(kira_audio_set_volume(&mixer, 50) == 50);
    assert(kira_audio_get_volume(&mixer) == 50);
    assert(kira_audio_get_effective_volume(&mixer) == 50);

    /* Clamping bounds */
    assert(kira_audio_set_volume(&mixer, -25) == 0);
    assert(kira_audio_get_volume(&mixer) == 0);
    assert(kira_audio_set_volume(&mixer, 150) == 100);
    assert(kira_audio_get_volume(&mixer) == 100);

    /* Delta adjustments */
    assert(kira_audio_adjust_volume(&mixer, -30) == 70);
    assert(kira_audio_adjust_volume(&mixer, 60) == 100);
    assert(kira_audio_adjust_volume(&mixer, -200) == 0);
    assert(kira_audio_set_volume(&mixer, 80) == 80);

    /* Mute toggle preserves underlying volume */
    assert(kira_audio_toggle_mute(&mixer) == true);
    assert(kira_audio_is_muted(&mixer) == true);
    assert(kira_audio_get_volume(&mixer) == 80);
    assert(kira_audio_get_effective_volume(&mixer) == 0);

    assert(kira_audio_toggle_mute(&mixer) == false);
    assert(kira_audio_is_muted(&mixer) == false);
    assert(kira_audio_get_effective_volume(&mixer) == 80);

    assert(kira_audio_set_mute(&mixer, true) == 0);
    assert(kira_audio_is_muted(&mixer) == true);

    /* NULL guards */
    assert(kira_audio_set_volume(NULL, 50) == -1);
    assert(kira_audio_set_mute(NULL, true) == -1);
    assert(kira_audio_get_volume(NULL) == 0);
}

static void test_mix_s16_clamping_and_scaling(void) {
    const int16_t a[6] = {  1000, -1000,  25000, -25000,  32767, -32768 };
    const int16_t b[6] = {  2000, -3000,  20000, -20000,  32767, -32768 };
    int16_t out[6];

    /* 100% volume with positive & negative saturation clamping */
    assert(kira_audio_mix_s16(out, a, b, 6, 100, false) == 6);
    assert(out[0] ==  3000);
    assert(out[1] == -4000);
    assert(out[2] ==  INT16_MAX);
    assert(out[3] ==  INT16_MIN);
    assert(out[4] ==  INT16_MAX);
    assert(out[5] ==  INT16_MIN);

    /* 50% volume scaling prevents clipping on sum=45000 -> 22500 */
    assert(kira_audio_mix_s16(out, a, b, 6, 50, false) == 6);
    assert(out[0] ==  1500);
    assert(out[1] == -2000);
    assert(out[2] ==  22500);
    assert(out[3] == -22500);
    assert(out[4] ==  32767);
    assert(out[5] == -32768);

    /* Muted -> silence */
    assert(kira_audio_mix_s16(out, a, b, 6, 100, true) == 6);
    for (size_t i = 0; i < 6; i++) {
        assert(out[i] == 0);
    }

    /* Zero volume -> silence */
    assert(kira_audio_mix_s16(out, a, b, 6, 0, false) == 6);
    for (size_t i = 0; i < 6; i++) {
        assert(out[i] == 0);
    }

    /* Volume > 100 clamped to 100 */
    assert(kira_audio_mix_s16(out, a, b, 6, 250, false) == 6);
    assert(out[0] == 3000);
    assert(out[2] == INT16_MAX);

    /* Single-stream mixing (NULL src_b) */
    assert(kira_audio_mix_s16(out, a, NULL, 6, 50, false) == 6);
    assert(out[0] == 500);
    assert(out[1] == -500);

    /* In-place mixing (dst == src_a) */
    int16_t inplace[4] = { 10000, -10000, 30000, -30000 };
    const int16_t add[4] = { 5000, -5000, 10000, -10000 };
    assert(kira_audio_mix_s16(inplace, inplace, add, 4, 100, false) == 4);
    assert(inplace[0] ==  15000);
    assert(inplace[1] == -15000);
    assert(inplace[2] ==  INT16_MAX);
    assert(inplace[3] ==  INT16_MIN);

    /* Context wrapper honors mixer volume & mute */
    kira_audio_mixer_t mixer;
    assert(kira_audio_init(&mixer) == 0);
    assert(kira_audio_set_volume(&mixer, 25) == 25);
    assert(kira_audio_mix_s16_ctx(&mixer, out, a, b, 6) == 6);
    assert(out[0] ==  750);
    assert(out[1] == -1000);

    assert(kira_audio_set_mute(&mixer, true) == 0);
    assert(kira_audio_mix_s16_ctx(&mixer, out, a, b, 6) == 6);
    assert(out[0] == 0 && out[1] == 0);

    /* Edge cases: NULL dst or 0 samples */
    assert(kira_audio_mix_s16(NULL, a, b, 6, 100, false) == 0);
    assert(kira_audio_mix_s16(out, a, b, 0, 100, false) == 0);
}

int main(void) {
    RUN_TEST(test_live_system_probe);
    RUN_TEST(test_parse_proc_asound_cards);
    RUN_TEST(test_synthetic_hardware_and_daemon_probe);
    RUN_TEST(test_volume_and_mute_controls);
    RUN_TEST(test_mix_s16_clamping_and_scaling);

    printf("All %d/%d KiraOS Audio & Mixer tests passed!\n", tests_passed, tests_run);
    return 0;
}

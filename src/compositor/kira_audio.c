/*
 * kira_audio.c — KiraOS v0.5.0 Linux Audio & Software Mixer Subsystem
 * Pure C11, zero external libraries.
 * Probes /proc/asound/cards, /dev/snd, and PipeWire/PulseAudio runtime sockets,
 * manages master volume & mute state, and provides saturating 16-bit PCM mixing.
 */
#define _POSIX_C_SOURCE 200809L

#include "kira_audio.h"

#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void trim_trailing(char *s) {
    if (!s) return;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' '  || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static const char *skip_ws(const char *p) {
    while (p && (*p == ' ' || *p == '\t')) {
        p++;
    }
    return p;
}

static void copy_trimmed(char *dst, size_t dst_cap, const char *src, size_t len) {
    if (!dst || dst_cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    while (len > 0 && (*src == ' ' || *src == '\t')) {
        src++;
        len--;
    }
    while (len > 0 && (src[len - 1] == ' ' || src[len - 1] == '\t' ||
                       src[len - 1] == '\r' || src[len - 1] == '\n')) {
        len--;
    }
    if (len >= dst_cap) {
        len = dst_cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

size_t kira_audio_parse_proc_cards(const char *text,
                                   kira_audio_card_t *out_cards,
                                   size_t max_cards) {
    if (!text || !out_cards || max_cards == 0) {
        return 0;
    }

    size_t count = 0;
    const char *line = text;
    bool have_active_card = false;

    while (*line != '\0') {
        const char *eol = strchr(line, '\n');
        size_t line_len = eol ? (size_t)(eol - line) : strlen(line);

        const char *p = line;
        const char *end = line + line_len;
        while (p < end && (*p == ' ' || *p == '\t')) {
            p++;
        }

        if (p < end && isdigit((unsigned char)*p)) {
            /* Card header line: " 0 [PCH            ]: HDA-Intel - HDA Intel PCH" */
            char *num_end = NULL;
            long idx = strtol(p, &num_end, 10);
            if (num_end > p && num_end < end) {
                const char *lbr = memchr(num_end, '[', (size_t)(end - num_end));
                const char *rbr = lbr ? memchr(lbr + 1, ']', (size_t)(end - (lbr + 1))) : NULL;
                if (lbr && rbr && count < max_cards) {
                    kira_audio_card_t *card = &out_cards[count];
                    memset(card, 0, sizeof(*card));
                    card->index = (int)idx;
                    copy_trimmed(card->id, sizeof(card->id), lbr + 1, (size_t)(rbr - (lbr + 1)));

                    const char *colon = memchr(rbr + 1, ':', (size_t)(end - (rbr + 1)));
                    if (colon && colon + 1 < end) {
                        copy_trimmed(card->short_name, sizeof(card->short_name),
                                     colon + 1, (size_t)(end - (colon + 1)));
                    }
                    count++;
                    have_active_card = true;
                } else {
                    have_active_card = false;
                }
            }
        } else if (have_active_card && count > 0 && p < end && *p != '-') {
            /* Continuation line with long card description */
            kira_audio_card_t *card = &out_cards[count - 1];
            if (card->long_name[0] == '\0') {
                copy_trimmed(card->long_name, sizeof(card->long_name),
                             p, (size_t)(end - p));
            }
            have_active_card = false;
        } else {
            have_active_card = false;
        }

        if (!eol) break;
        line = eol + 1;
    }

    return count;
}

static bool probe_proc_cards_file(const char *path,
                                  kira_audio_card_t *cards,
                                  size_t max_cards,
                                  size_t *out_count) {
    *out_count = 0;
    if (!path || !*path) return false;

    FILE *fp = fopen(path, "r");
    if (!fp) return false;

    char buf[8192];
    size_t total = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[total] = '\0';

    *out_count = kira_audio_parse_proc_cards(buf, cards, max_cards);
    return true;
}

static void probe_dev_snd_dir(const char *dir_path, kira_audio_dev_snd_t *out) {
    memset(out, 0, sizeof(*out));
    if (!dir_path || !*dir_path) return;

    DIR *dir = opendir(dir_path);
    if (!dir) return;

    out->dev_snd_present = true;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        const char *name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
            continue;
        }
        /* Ignore subdirectories like by-path / by-id */
        char full[KIRA_AUDIO_PATH_LEN];
        int n = snprintf(full, sizeof(full), "%s/%s", dir_path, name);
        if (n <= 0 || (size_t)n >= sizeof(full)) {
            continue;
        }
        struct stat st;
        if (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
            continue;
        }

        out->total_nodes++;
        if (strncmp(name, "controlC", 8) == 0) {
            out->control_nodes++;
        } else if (strncmp(name, "pcmC", 4) == 0) {
            size_t len = strlen(name);
            if (len > 4 && name[len - 1] == 'p') {
                out->playback_nodes++;
            } else if (len > 4 && name[len - 1] == 'c') {
                out->capture_nodes++;
            }
        }
    }

    closedir(dir);
}

static bool is_unix_socket_path(const char *path) {
    if (!path || !*path) return false;
    struct stat st;
    if (stat(path, &st) != 0) {
        return false;
    }
    return S_ISSOCK(st.st_mode);
}

static bool check_runtime_dir_sockets(const char *base_dir, kira_audio_status_t *st) {
    if (!base_dir || !*base_dir) return false;

    bool found_any = false;
    char candidate[KIRA_AUDIO_PATH_LEN];

    if (!st->pipewire_socket_found) {
        const char *pw_rel[] = { "pipewire-0", "pipewire-0-manager" };
        for (size_t i = 0; i < sizeof(pw_rel) / sizeof(pw_rel[0]); i++) {
            int n = snprintf(candidate, sizeof(candidate), "%s/%s", base_dir, pw_rel[i]);
            if (n > 0 && (size_t)n < sizeof(candidate) && is_unix_socket_path(candidate)) {
                st->pipewire_socket_found = true;
                snprintf(st->pipewire_socket_path, sizeof(st->pipewire_socket_path), "%s", candidate);
                found_any = true;
                break;
            }
        }
    }

    if (!st->pulseaudio_socket_found) {
        const char *pa_rel[] = { "pulse/native", "pulse-native" };
        for (size_t i = 0; i < sizeof(pa_rel) / sizeof(pa_rel[0]); i++) {
            int n = snprintf(candidate, sizeof(candidate), "%s/%s", base_dir, pa_rel[i]);
            if (n > 0 && (size_t)n < sizeof(candidate) && is_unix_socket_path(candidate)) {
                st->pulseaudio_socket_found = true;
                snprintf(st->pulseaudio_socket_path, sizeof(st->pulseaudio_socket_path), "%s", candidate);
                found_any = true;
                break;
            }
        }
    }

    return found_any;
}

static void probe_daemon_sockets(const char *explicit_runtime_dir, kira_audio_status_t *st) {
    if (explicit_runtime_dir && *explicit_runtime_dir) {
        (void)check_runtime_dir_sockets(explicit_runtime_dir, st);
        return;
    }

    const char *xdg = getenv("XDG_RUNTIME_DIR");
    if (xdg && *xdg) {
        (void)check_runtime_dir_sockets(xdg, st);
    }

    /* Check current user's /run/user/<uid> */
    char uid_dir[KIRA_AUDIO_PATH_LEN];
    int n = snprintf(uid_dir, sizeof(uid_dir), "/run/user/%lu", (unsigned long)geteuid());
    if (n > 0 && (size_t)n < sizeof(uid_dir)) {
        if (!xdg || strcmp(xdg, uid_dir) != 0) {
            (void)check_runtime_dir_sockets(uid_dir, st);
        }
    }

    /* Fallback: scan /run/user entries if neither socket has been found yet */
    if (!st->pipewire_socket_found && !st->pulseaudio_socket_found) {
        DIR *dir = opendir("/run/user");
        if (dir) {
            struct dirent *ent;
            while ((ent = readdir(dir)) != NULL) {
                if (ent->d_name[0] == '.') continue;
                char user_dir[KIRA_AUDIO_PATH_LEN];
                int m = snprintf(user_dir, sizeof(user_dir), "/run/user/%s", ent->d_name);
                if (m > 0 && (size_t)m < sizeof(user_dir)) {
                    (void)check_runtime_dir_sockets(user_dir, st);
                    if (st->pipewire_socket_found && st->pulseaudio_socket_found) {
                        break;
                    }
                }
            }
            closedir(dir);
        }
    }
}

static kira_audio_backend_t resolve_backend(const kira_audio_status_t *st) {
    if (st->pipewire_socket_found) {
        return KIRA_AUDIO_BACKEND_PIPEWIRE;
    }
    if (st->pulseaudio_socket_found) {
        return KIRA_AUDIO_BACKEND_PULSEAUDIO;
    }
    if (st->card_count > 0 || st->dev_snd.playback_nodes > 0 ||
        st->dev_snd.capture_nodes > 0 || st->dev_snd.control_nodes > 0) {
        return KIRA_AUDIO_BACKEND_ALSA;
    }
    return KIRA_AUDIO_BACKEND_NONE;
}

int kira_audio_probe_paths(kira_audio_mixer_t *mixer,
                           const char *proc_cards_path,
                           const char *dev_snd_dir,
                           const char *runtime_dir) {
    if (!mixer) return -1;

    kira_audio_status_t st;
    memset(&st, 0, sizeof(st));

    const char *cards_path = proc_cards_path ? proc_cards_path : "/proc/asound/cards";
    const char *snd_path   = dev_snd_dir ? dev_snd_dir : "/dev/snd";

    st.proc_asound_available = probe_proc_cards_file(cards_path, st.cards,
                                                     KIRA_AUDIO_MAX_CARDS, &st.card_count);
    probe_dev_snd_dir(snd_path, &st.dev_snd);
    probe_daemon_sockets(runtime_dir, &st);

    st.active_backend = resolve_backend(&st);
    st.master_volume  = mixer->master_volume;
    st.muted          = mixer->muted;

    mixer->status = st;
    return 0;
}

int kira_audio_probe(kira_audio_mixer_t *mixer) {
    return kira_audio_probe_paths(mixer, NULL, NULL, NULL);
}

int kira_audio_init(kira_audio_mixer_t *mixer) {
    if (!mixer) return -1;
    memset(mixer, 0, sizeof(*mixer));
    mixer->master_volume = KIRA_AUDIO_DEFAULT_VOLUME;
    mixer->muted = false;
    return kira_audio_probe(mixer);
}

int kira_audio_get_status(const kira_audio_mixer_t *mixer, kira_audio_status_t *out_status) {
    if (!mixer || !out_status) return -1;
    *out_status = mixer->status;
    out_status->master_volume = mixer->master_volume;
    out_status->muted = mixer->muted;
    return 0;
}

const char *kira_audio_backend_name(kira_audio_backend_t backend) {
    switch (backend) {
        case KIRA_AUDIO_BACKEND_PIPEWIRE:   return "pipewire";
        case KIRA_AUDIO_BACKEND_PULSEAUDIO: return "pulseaudio";
        case KIRA_AUDIO_BACKEND_ALSA:       return "alsa";
        case KIRA_AUDIO_BACKEND_NONE:
        default:                            return "none";
    }
}

int kira_audio_format_status(const kira_audio_mixer_t *mixer, char *buf, size_t buf_cap) {
    if (!mixer || !buf || buf_cap == 0) return -1;
    kira_audio_status_t st;
    if (kira_audio_get_status(mixer, &st) != 0) return -1;

    int n = snprintf(buf, buf_cap,
                     "backend=%s cards=%zu snd_nodes=%u vol=%u%% muted=%s",
                     kira_audio_backend_name(st.active_backend),
                     st.card_count,
                     st.dev_snd.total_nodes,
                     (unsigned)st.master_volume,
                     st.muted ? "yes" : "no");
    if (n < 0) return -1;
    trim_trailing(buf);
    (void)skip_ws(buf);
    return ((size_t)n < buf_cap) ? 0 : -2;
}

int kira_audio_set_volume(kira_audio_mixer_t *mixer, int volume) {
    if (!mixer) return -1;
    if (volume < 0) volume = 0;
    if (volume > 100) volume = 100;
    mixer->master_volume = (uint8_t)volume;
    mixer->status.master_volume = mixer->master_volume;
    return (int)mixer->master_volume;
}

int kira_audio_adjust_volume(kira_audio_mixer_t *mixer, int delta) {
    if (!mixer) return -1;
    return kira_audio_set_volume(mixer, (int)mixer->master_volume + delta);
}

uint8_t kira_audio_get_volume(const kira_audio_mixer_t *mixer) {
    if (!mixer) return 0;
    return mixer->master_volume;
}

uint8_t kira_audio_get_effective_volume(const kira_audio_mixer_t *mixer) {
    if (!mixer || mixer->muted) return 0;
    return mixer->master_volume;
}

int kira_audio_set_mute(kira_audio_mixer_t *mixer, bool muted) {
    if (!mixer) return -1;
    mixer->muted = muted;
    mixer->status.muted = muted;
    return 0;
}

bool kira_audio_toggle_mute(kira_audio_mixer_t *mixer) {
    if (!mixer) return false;
    mixer->muted = !mixer->muted;
    mixer->status.muted = mixer->muted;
    return mixer->muted;
}

bool kira_audio_is_muted(const kira_audio_mixer_t *mixer) {
    if (!mixer) return false;
    return mixer->muted;
}

size_t kira_audio_mix_s16(int16_t *dst,
                          const int16_t *src_a,
                          const int16_t *src_b,
                          size_t sample_count,
                          uint8_t master_volume,
                          bool muted) {
    if (!dst || sample_count == 0) {
        return 0;
    }

    if (muted || master_volume == 0) {
        memset(dst, 0, sample_count * sizeof(int16_t));
        return sample_count;
    }

    int32_t vol = (master_volume > 100) ? 100 : (int32_t)master_volume;

    for (size_t i = 0; i < sample_count; i++) {
        int32_t a = src_a ? (int32_t)src_a[i] : 0;
        int32_t b = src_b ? (int32_t)src_b[i] : 0;
        int32_t sum = a + b;
        int32_t scaled = (sum * vol) / 100;

        if (scaled > INT16_MAX) {
            scaled = INT16_MAX;
        } else if (scaled < INT16_MIN) {
            scaled = INT16_MIN;
        }
        dst[i] = (int16_t)scaled;
    }

    return sample_count;
}

size_t kira_audio_mix_s16_ctx(const kira_audio_mixer_t *mixer,
                              int16_t *dst,
                              const int16_t *src_a,
                              const int16_t *src_b,
                              size_t sample_count) {
    if (!mixer) return 0;
    return kira_audio_mix_s16(dst, src_a, src_b, sample_count,
                              mixer->master_volume, mixer->muted);
}

/*
 * test_compositor_hardening.c — KiraOS v0.1.0-alpha kira-compositor Hardening Regression Test
 *
 * Standalone C11 regression test exercising compiled ./build/kira-compositor and
 * ./build/kira-ai binaries via fork()/execv() with zero hardcoded workspace paths:
 *
 *   Test 1 (Headless performance / P1-2 regression):
 *     Run ./build/kira-compositor in headless mode, measure wall-clock elapsed time
 *     via clock_gettime(CLOCK_MONOTONIC), verify exit 0 and elapsed < 1500 ms.
 *
 *   Test 2 (Live AF_UNIX IPC + PNG framebuffer export):
 *     Spawn ./build/kira-ai --daemon <tmp_sock>, run
 *     ./build/kira-compositor --demo-ipc <tmp_sock> <tmp_png>, verify exit 0 and
 *     <tmp_png> exists with valid PNG magic (\x89PNG\r\n\x1a\n) and size > 1024 bytes,
 *     then terminate kira-ai with SIGTERM and clean up <tmp_png> and <tmp_sock>.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define COMPOSITOR_BIN         "./build/kira-compositor"
#define AI_BIN                 "./build/kira-ai"
#define HEADLESS_MAX_MS        1500.0
#define PNG_MIN_BYTES          1024L
#define DAEMON_WAIT_TIMEOUT_MS 2000
#define DAEMON_STOP_TIMEOUT_MS 2000

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        /* resume remaining sleep */
    }
}

static double elapsed_ms(const struct timespec *start, const struct timespec *end) {
    double sec = (double)(end->tv_sec - start->tv_sec);
    double nsec = (double)(end->tv_nsec - start->tv_nsec);
    return sec * 1000.0 + nsec / 1000000.0;
}

static void redirect_stdio_devnull(void) {
    int fd = open("/dev/null", O_RDWR);
    if (fd >= 0) {
        (void)dup2(fd, STDIN_FILENO);
        (void)dup2(fd, STDOUT_FILENO);
        (void)dup2(fd, STDERR_FILENO);
        if (fd > STDERR_FILENO) {
            close(fd);
        }
    }
}

static pid_t spawn_process(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        redirect_stdio_devnull();
        execv(argv[0], argv);
        _exit(127);
    }
    return pid;
}

static int wait_child_exit_code(pid_t pid, int *exit_code_out) {
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
    if (!WIFEXITED(status)) {
        if (exit_code_out) {
            *exit_code_out = -1;
        }
        return -1;
    }
    if (exit_code_out) {
        *exit_code_out = WEXITSTATUS(status);
    }
    return 0;
}

static int run_test_headless_timing(double *out_ms) {
    struct timespec t0, t1;
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        fprintf(stderr, "FAIL [test1]: clock_gettime(start) failed: %s\n", strerror(errno));
        return -1;
    }

    char *argv[] = { COMPOSITOR_BIN, NULL };
    pid_t pid = spawn_process(argv);
    if (pid < 0) {
        fprintf(stderr, "FAIL [test1]: fork() failed for %s: %s\n", COMPOSITOR_BIN, strerror(errno));
        return -1;
    }

    int exit_code = -1;
    if (wait_child_exit_code(pid, &exit_code) != 0) {
        fprintf(stderr, "FAIL [test1]: %s did not exit normally\n", COMPOSITOR_BIN);
        return -1;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        fprintf(stderr, "FAIL [test1]: clock_gettime(end) failed: %s\n", strerror(errno));
        return -1;
    }

    double ms = elapsed_ms(&t0, &t1);
    if (out_ms) {
        *out_ms = ms;
    }

    if (exit_code != 0) {
        fprintf(stderr, "FAIL [test1]: %s exited with code %d (expected 0)\n", COMPOSITOR_BIN, exit_code);
        return -1;
    }
    if (ms >= HEADLESS_MAX_MS) {
        fprintf(stderr, "FAIL [test1]: headless runtime %.2f ms >= %.0f ms threshold\n",
                ms, HEADLESS_MAX_MS);
        return -1;
    }
    return 0;
}

static bool wait_for_socket_ready(const char *sock_path, pid_t daemon_pid) {
    for (int waited = 0; waited < DAEMON_WAIT_TIMEOUT_MS; waited += 10) {
        struct stat st;
        if (stat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            return true;
        }
        int status = 0;
        pid_t r = waitpid(daemon_pid, &status, WNOHANG);
        if (r == daemon_pid) {
            return false;
        }
        sleep_ms(10);
    }
    return false;
}

static void stop_daemon(pid_t daemon_pid) {
    if (daemon_pid <= 0) {
        return;
    }
    (void)kill(daemon_pid, SIGTERM);
    for (int waited = 0; waited < DAEMON_STOP_TIMEOUT_MS; waited += 10) {
        int status = 0;
        pid_t r = waitpid(daemon_pid, &status, WNOHANG);
        if (r == daemon_pid || (r < 0 && errno == ECHILD)) {
            return;
        }
        sleep_ms(10);
    }
    (void)kill(daemon_pid, SIGKILL);
    int status = 0;
    while (waitpid(daemon_pid, &status, 0) < 0 && errno == EINTR) {
        /* reap */
    }
}

static int verify_png_file(const char *png_path, long *size_out) {
    static const uint8_t kPngMagic[8] = {
        0x89U, 'P', 'N', 'G', '\r', '\n', 0x1AU, '\n'
    };

    struct stat st;
    if (stat(png_path, &st) != 0) {
        fprintf(stderr, "FAIL [test2]: PNG file %s not found: %s\n", png_path, strerror(errno));
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "FAIL [test2]: %s is not a regular file\n", png_path);
        return -1;
    }
    if ((long)st.st_size <= PNG_MIN_BYTES) {
        fprintf(stderr, "FAIL [test2]: PNG size %ld bytes <= %ld bytes\n",
                (long)st.st_size, PNG_MIN_BYTES);
        return -1;
    }

    FILE *fp = fopen(png_path, "rb");
    if (!fp) {
        fprintf(stderr, "FAIL [test2]: fopen(%s) failed: %s\n", png_path, strerror(errno));
        return -1;
    }
    uint8_t header[8];
    size_t nread = fread(header, 1, sizeof(header), fp);
    fclose(fp);

    if (nread != sizeof(header) || memcmp(header, kPngMagic, sizeof(kPngMagic)) != 0) {
        fprintf(stderr, "FAIL [test2]: invalid PNG magic header in %s\n", png_path);
        return -1;
    }

    if (size_out) {
        *size_out = (long)st.st_size;
    }
    return 0;
}

static int run_test_demo_ipc_png(long *png_size_out) {
    char tmp_dir[] = "/tmp/kira_comp_hardening_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        fprintf(stderr, "FAIL [test2]: mkdtemp() failed: %s\n", strerror(errno));
        return -1;
    }

    char tmp_sock[104];
    char tmp_png[128];
    int n1 = snprintf(tmp_sock, sizeof(tmp_sock), "%s/ai.sock", tmp_dir);
    int n2 = snprintf(tmp_png, sizeof(tmp_png), "%s/demo.png", tmp_dir);
    if (n1 <= 0 || (size_t)n1 >= sizeof(tmp_sock) || n2 <= 0 || (size_t)n2 >= sizeof(tmp_png)) {
        fprintf(stderr, "FAIL [test2]: temporary path formatting overflow\n");
        (void)rmdir(tmp_dir);
        return -1;
    }

    int rc = -1;
    pid_t ai_pid = -1;

    char *ai_argv[] = { AI_BIN, "--daemon", tmp_sock, NULL };
    ai_pid = spawn_process(ai_argv);
    if (ai_pid < 0) {
        fprintf(stderr, "FAIL [test2]: failed to spawn %s: %s\n", AI_BIN, strerror(errno));
        goto cleanup;
    }

    if (!wait_for_socket_ready(tmp_sock, ai_pid)) {
        fprintf(stderr, "FAIL [test2]: %s socket %s did not become ready within %d ms\n",
                AI_BIN, tmp_sock, DAEMON_WAIT_TIMEOUT_MS);
        goto cleanup;
    }

    char *comp_argv[] = { COMPOSITOR_BIN, "--demo-ipc", tmp_sock, tmp_png, NULL };
    pid_t comp_pid = spawn_process(comp_argv);
    if (comp_pid < 0) {
        fprintf(stderr, "FAIL [test2]: failed to spawn %s: %s\n", COMPOSITOR_BIN, strerror(errno));
        goto cleanup;
    }

    int comp_exit = -1;
    if (wait_child_exit_code(comp_pid, &comp_exit) != 0 || comp_exit != 0) {
        fprintf(stderr, "FAIL [test2]: %s --demo-ipc exited with code %d (expected 0)\n",
                COMPOSITOR_BIN, comp_exit);
        goto cleanup;
    }

    if (verify_png_file(tmp_png, png_size_out) != 0) {
        goto cleanup;
    }

    rc = 0;

cleanup:
    stop_daemon(ai_pid);
    (void)unlink(tmp_png);
    (void)unlink(tmp_sock);
    (void)rmdir(tmp_dir);
    return rc;
}

int main(void) {
    if (access(COMPOSITOR_BIN, X_OK) != 0) {
        fprintf(stderr, "FAIL: %s is not executable (run from kiraos-os root)\n", COMPOSITOR_BIN);
        return 1;
    }
    if (access(AI_BIN, X_OK) != 0) {
        fprintf(stderr, "FAIL: %s is not executable (run from kiraos-os root)\n", AI_BIN);
        return 1;
    }

    double headless_ms = 0.0;
    if (run_test_headless_timing(&headless_ms) != 0) {
        return 1;
    }

    long png_bytes = 0;
    if (run_test_demo_ipc_png(&png_bytes) != 0) {
        return 1;
    }

    printf("PASS: test_compositor_hardening (headless=%.1fms < 1500ms, demo-ipc PNG=%ld bytes)\n",
           headless_ms, png_bytes);
    return 0;
}

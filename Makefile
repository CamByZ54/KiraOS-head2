CC := gcc
CFLAGS := -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Iinclude -ffunction-sections -fdata-sections -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero
ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
CFLAGS += -fcf-protection=full -Wl,-z,ibt,-z,shstk
endif

BINS := build/kira-init build/kira-run build/kira-pkg build/kira-ai build/kira-compositor build/kira-ctl

.PHONY: all test qa bench clean help size audit-reachability security-audit

all: $(BINS)

build/kira-init: src/init/kira_init.c src/init/kira_svc.c src/init/kira_config.c src/init/kira_log.c src/common/kira_ota.c src/init/kira_cron.c src/init/kira_auth.c src/init/kira_snap.c src/init/kira_kv.c src/init/kira_disk.c src/common/kira_crash.c src/init/kira_gpt.c src/init/kira_overlay.c src/init/kira_doctor.c src/init/kira_idle.c src/init/kira_fstab.c src/init/kira_fan.c src/init/kira_charge.c src/init/kira_usbc.c src/init/kira_ntp.c src/init/kira_squash.c src/init/kira_sysctl.c src/common/kira_acpi.c src/init/kira_efivar.c src/init/kira_uevent.c src/init/kira_bus.c src/init/kira_route.c src/init/kira_kmod.c src/init/kira_cpio.c src/common/kira_zram.c src/init/kira_smart.c src/init/kira_hosts.c src/init/kira_rtc.c src/init/kira_wifi.c src/init/kira_loop.c src/init/kira_dag.c src/init/kira_telemetry.c src/init/kira_guard.c src/init/kira_logq.c src/init/kira_luks.c src/init/kira_ctl.c src/init/kira_evloop.c src/init/kira_btrfs.c src/init/kira_netlink.c src/init/kira_cgroupv2.c src/init/kira_wireguard.c src/init/kira_dbus_bridge.c src/init/kira_udev_rules.c src/init/kira_dmverity.c src/init/kira_systemd_unit.c src/init/kira_pcap.c src/init/kira_iouring.c src/init/kira_nftables.c src/init/kira_fs_inotify.c src/init/kira_nvme_io.c src/common/kira_tpm2.c src/common/kira_proc_maps.c src/init/kira_cgroup_io.c src/init/kira_ring_mpsc.c src/init/kira_efi_gpt_boot.c src/init/kira_mem_arena.c src/init/kira_initramfs.c src/init/kira_timer_wheel.c src/init/kira_mptcp_sched.c src/init/kira_ota_verity_bundle.c src/init/kira_ext4_sb.c src/init/kira_sched_edf.c src/init/kira_elf_dwarf.c src/init/kira_elf_unwind.c src/init/kira_gpt_backup.c src/init/kira_worksteal.c src/common/kira_fs_atomic.c src/common/kira_mseal.c src/common/kira_capsule.c src/common/kira_rescue16k.c src/common/kira_kabi612.c src/common/kira_net_iso.c src/common/kira_crashpoint.c src/common/kira_quorum_probe.c src/common/kira_lease_seal.c src/common/kira_mglru_psi.c src/common/kira_worm_ratchet.c src/common/kira_visitrim.c src/common/kira_crypto.c src/init/kira_depfence.c src/init/kira_pnparb.c src/init/kira_seccomp_audit.c src/init/kira_fast_lpc.c src/init/kira_power_tree.c src/common/kira_rundown.c src/init/kira_miniboot.c src/init/kira_cancelq.c src/init/kira_mach_cap.c src/init/kira_apfs_clone.c src/init/kira_sip_gate.c src/init/kira_springboard.c src/init/kira_darling_mach.c src/init/kira_wait_graph.c src/init/kira_task_coalition.c src/init/kira_net_policy_fd.c src/init/kira_boot_order_dag.c src/init/kira_w41_t1_init_bridge.c src/init/kira_ios_ext_host.c src/init/kira_seclave_vault.c src/init/kira_firmware_recovery.c src/init/kira_tcc_audit.c src/init/kira_mach_voucher.c src/init/kira_linux7_landlock.c src/init/kira_w45_t1_init_bridge.c src/init/kira_proc_sandbox.c src/init/kira_dev_tree.c src/common/kira_trace_ring.c src/common/kira_utf_nls.c src/init/kira_boot_handoff.c src/common/kira_pki_trust.c src/common/kira_clock_sched.c src/init/kira_blk_cache.c src/init/kira_t1_init_wiring.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Wl,-z,now -Wl,--gc-sections $^ -o $@

build/kira-run: src/runtime/core/kira_run.c src/runtime/win32/kira_gaming.c src/runtime/android/kira_apk.c src/runtime/core/kira_pwa.c src/runtime/core/kira_cgroup.c src/runtime/core/kira_ns.c src/runtime/core/kira_fw.c src/runtime/gpu/kira_shader.c src/runtime/core/kira_gamepad.c src/runtime/core/kira_sockmon.c src/common/kira_elf.c src/runtime/win32/kira_pe.c src/runtime/core/kira_vpn.c src/runtime/core/kira_hud.c src/runtime/core/kira_haptics.c src/runtime/core/kira_prof.c src/runtime/core/kira_dhcp.c src/runtime/android/kira_waydroid.c src/runtime/win32/kira_vdf.c src/runtime/win32/kira_reg.c src/runtime/android/kira_adb.c src/runtime/core/kira_perm.c src/runtime/apple/kira_macho.c src/runtime/android/kira_dex.c src/runtime/core/kira_gprof.c src/runtime/core/kira_seccomp.c src/runtime/core/kira_hid.c src/common/kira_wine.c src/common/kira_vk.c src/runtime/core/kira_flatpak.c src/runtime/core/kira_elf_dyn.c src/runtime/android/kira_binder.c src/runtime/win32/kira_dxvk.c src/runtime/core/kira_ebpf_elf.c src/runtime/win32/kira_gamemode.c src/runtime/win32/kira_steam_compat.c src/runtime/core/kira_oci_image.c src/runtime/core/kira_landlock.c src/runtime/android/kira_apk_manifest.c src/runtime/core/kira_elf_sym.c src/runtime/gpu/kira_vulkan_pipeline.c src/runtime/android/kira_android_art.c src/runtime/core/kira_elf_reloc.c src/runtime/gpu/kira_shader_spirv.c src/runtime/android/kira_android_aab.c src/runtime/core/kira_elf_loader.c src/runtime/android/kira_android_selinux.c src/runtime/core/kira_elf_ldso.c src/runtime/gpu/kira_vk_sync2.c src/runtime/android/kira_android_binder_rpc.c src/runtime/gpu/kira_vk_mem.c src/runtime/android/kira_android_keystore.c src/runtime/gpu/kira_vk_desc.c src/runtime/android/kira_android_zygote.c src/runtime/core/kira_portal_fd.c src/common/kira_kabi612.c src/runtime/core/kira_compat_capsule.c src/common/kira_ed25519.c src/common/kira_crypto.c src/common/kira_net_iso.c src/runtime/core/kira_horizon_dns.c src/runtime/core/kira_fhr_ring.c src/runtime/core/kira_uad.c src/runtime/core/kira_shot.c src/runtime/apple/kira_plist.c src/runtime/apple/kira_mac_bundle.c src/runtime/apple/kira_darwin_abi.c src/runtime/apple/kira_metal_vk.c src/runtime/apple/kira_ipa.c src/runtime/apple/kira_ios_sandbox.c src/runtime/apple/kira_ios_uikit_bridge.c src/runtime/apple/kira_dyld_cache.c src/runtime/apple/kira_mach_bridge.c src/runtime/win32/kira_shimdb.c src/runtime/android/kira_binderbox.c src/runtime/android/kira_gpu_ioctl.c src/runtime/core/kira_fast_acl.c src/runtime/apple/kira_argbuf_vk.c src/runtime/core/kira_obj_table.c src/runtime/core/kira_proto_vm.c src/common/kira_rundown.c src/runtime/android/kira_art16_gate.c src/runtime/apple/kira_trie_bind.c src/runtime/apple/kira_mesh_icb.c src/runtime/apple/kira_scene_fsm.c src/runtime/apple/kira_mach_guard.c src/runtime/abi/kira_abins.c src/runtime/abi/kira_fault_bridge.c src/runtime/io/kira_uring_netpipe.c src/runtime/android/kira_waydroid_art.c src/runtime/vm/kira_cros_mvm.c src/runtime/apple/kira_dyld4_fixups.c src/runtime/core/kira_t3_w42_wiring.c src/runtime/core/kira_t3_run_wiring.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Wl,-z,now -Wl,--gc-sections $^ -o $@

build/kira-pkg: src/pkg/kira_pkg.c src/common/kira_crypto.c src/pkg/kira_vault.c src/pkg/kira_http.c src/pkg/kira_dns.c src/pkg/kira_lz4.c src/pkg/kira_x509.c src/pkg/kira_tls.c src/pkg/kira_curve.c src/pkg/kira_store.c src/pkg/kira_semver.c src/pkg/kira_tar.c src/pkg/kira_ssh.c src/pkg/kira_mdns.c src/pkg/kira_drop.c src/pkg/kira_aes.c src/pkg/kira_zip.c src/pkg/kira_toml.c src/pkg/kira_mime.c src/pkg/kira_h2.c src/pkg/kira_kdf.c src/pkg/kira_delta.c src/pkg/kira_aead.c src/pkg/kira_mirror.c src/pkg/kira_proxy.c src/common/kira_ed25519.c src/pkg/kira_xattr.c src/pkg/kira_zstd_hdr.c src/pkg/kira_dbus_xml.c src/pkg/kira_secboot_pe.c src/pkg/kira_quic_hdr.c src/pkg/kira_ssh_wire.c src/pkg/kira_tls13_ks.c src/pkg/kira_fido2_cbor.c src/pkg/kira_bbr_cc.c src/pkg/kira_acme_jws.c src/pkg/kira_passkey_ecdsa.c src/pkg/kira_dns_doh.c src/pkg/kira_wireguard_noise.c src/pkg/kira_http3_qpack.c src/pkg/kira_ssh_ed25519_cert.c src/pkg/kira_bgp_rpki.c src/common/kira_fs_atomic.c src/pkg/kira_txpkg.c src/common/kira_net_iso.c src/common/kira_kabi612.c src/pkg/kira_dlc.c src/common/kira_elf.c src/pkg/kira_reloccas.c src/pkg/kira_keyseal.c src/pkg/kira_hive_wal.c src/pkg/kira_prov_gate.c src/pkg/kira_trust_chain.c src/pkg/kira_t1_pkg_wiring.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Wl,-z,now -Wl,--gc-sections $^ -o $@

build/kira-ai: src/ai/kira_ai.c src/common/kira_ipc.c src/ai/kira_models.c src/ai/kira_tok.c src/ai/kira_chat_ui.c src/ai/kira_md.c src/ai/kira_search.c src/ai/kira_jsonrpc.c src/ai/kira_wsock.c src/ai/kira_gemm.c src/ai/kira_vec.c src/ai/kira_prompt.c src/ai/kira_sse.c src/ai/kira_schema.c src/ai/kira_chunk.c src/ai/kira_gguf.c src/ai/kira_kvcache.c src/ai/kira_bpe.c src/ai/kira_sampler.c src/ai/kira_rope.c src/ai/kira_rag_index.c src/ai/kira_quant_q4k.c src/ai/kira_spec_decode.c src/ai/kira_lora.c src/ai/kira_flash_attn.c src/ai/kira_moe_router.c src/ai/kira_ssm_mamba.c src/ai/kira_paged_kv_quant.c src/common/kira_zram.c src/ai/kira_arg_sanitize.c src/ai/kira_cap_delegate.c src/ai/kira_ksym.c src/ai/kira_output_guard.c src/ai/kira_quarantine.c src/common/kira_thermal_router.c src/ai/kira_ai_sched_io.c src/ai/kira_ifc.c src/ai/kira_skill_cfi.c src/ai/kira_fastpath_bi.c src/ai/kira_quant_iq4.c src/ai/kira_tripwire.c src/common/kira_nls.c src/common/kira_ambient_drop.c src/ai/kira_undo_wal.c src/common/kira_visitrim.c src/common/kira_utf8.c src/ai/kira_loop_breaker.c src/ai/kira_suffix_spec.c src/ai/kira_xgram_mask.c src/ai/kira_radix_sink_kv.c src/ai/kira_mcp_pin.c src/ai/kira_turbo_kv.c src/common/kira_crypto.c src/ai/kira_lora_mux.c src/ai/kira_filtered_rag.c src/common/kira_rundown.c src/ai/kira_ctx_compact.c src/ai/kira_barge_ux.c src/ai/kira_w42_capgate.c src/ai/kira_w42_stream_ux.c src/ai/kira_w42_graph_bm25.c src/ai/kira_w42_bitpack158.c src/ai/kira_t4_w42_wiring.c src/ai/kira_t4_ai_wiring.c src/ai/kira_w45_mla_cache.c src/ai/kira_w45_mxfp4_kernels.c src/ai/kira_w45_camel_taint.c src/ai/kira_w45_apple_ai_mcp.c src/ai/kira_w45_t4_bridge.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Wl,-z,now -Wl,--gc-sections $^ -lm -o $@

build/kira-compositor: src/compositor/kira_compositor.c src/compositor/kira_drm.c src/common/kira_ipc.c src/compositor/kira_wm.c src/compositor/kira_pty.c src/compositor/kira_vt.c src/compositor/kira_net.c src/compositor/kira_power.c src/compositor/kira_audio.c src/compositor/kira_bt.c src/compositor/kira_fs.c src/compositor/kira_proc.c src/compositor/kira_notify.c src/compositor/kira_clip.c src/compositor/kira_apps.c src/compositor/kira_keymap.c src/compositor/kira_theme.c src/compositor/kira_edid.c src/compositor/kira_input.c src/compositor/kira_hw.c src/compositor/kira_wl.c src/compositor/kira_png.c src/compositor/kira_a11y.c src/compositor/kira_font.c src/compositor/kira_wav.c src/compositor/kira_anim.c src/compositor/kira_color.c src/compositor/kira_rec.c src/compositor/kira_chart.c src/compositor/kira_files_ui.c src/compositor/kira_dock.c src/compositor/kira_term_ui.c src/compositor/kira_settings_ui.c src/compositor/kira_media.c src/compositor/kira_pdf.c src/compositor/kira_ws.c src/compositor/kira_locale.c src/compositor/kira_print.c src/compositor/kira_cam.c src/compositor/kira_damage.c src/compositor/kira_avrcp.c src/compositor/kira_gesture.c src/compositor/kira_monitors.c src/compositor/kira_jpeg.c src/compositor/kira_eq.c src/compositor/kira_palette.c src/common/kira_utf8.c src/compositor/kira_touch.c src/compositor/kira_abuf.c src/compositor/kira_svg.c src/compositor/kira_annotate.c src/compositor/kira_snapzone.c src/compositor/kira_dnd.c src/compositor/kira_hotkey.c src/compositor/kira_pip.c src/compositor/kira_cursor.c src/compositor/kira_blur.c src/compositor/kira_xkb.c src/compositor/kira_mixer.c src/compositor/kira_wayland_proto.c src/compositor/kira_profiler_ui.c src/compositor/kira_dmabuf.c src/compositor/kira_font_ttf.c src/compositor/kira_alsa.c src/compositor/kira_pty_vt100.c src/compositor/kira_edid_hdr.c src/compositor/kira_pipewire.c src/compositor/kira_bluetooth_hci.c src/compositor/kira_iccp.c src/compositor/kira_clipboard_mime.c src/compositor/kira_drm_atomic.c src/compositor/kira_drm_atomic_ioctl.c src/compositor/kira_wayland_dmabuf.c src/compositor/kira_opus_ogg.c src/compositor/kira_wayland_xdg.c src/compositor/kira_wayland_seat.c src/compositor/kira_webp_hdr.c src/compositor/kira_wayland_shm.c src/compositor/kira_mp4_box.c src/compositor/kira_wayland_layer.c src/compositor/kira_flac_hdr.c src/compositor/kira_wayland_frac.c src/compositor/kira_fsr_upscale.c src/compositor/kira_av1_obu.c src/compositor/kira_wayland_input_method.c src/compositor/kira_hdr_tonemap.c src/compositor/kira_wayland_dnd_proto.c src/compositor/kira_hevc_nal.c src/compositor/kira_wayland_screencopy.c src/compositor/kira_aac_adts.c src/compositor/fb.c src/compositor/kira_sdf_gfx.c src/compositor/kira_vector_icons.c src/compositor/kira_action_registry.c src/compositor/kira_a2ui.c src/common/kira_nls.c src/common/kira_ambient_drop.c src/common/kira_thermal_router.c src/compositor/kira_wl_fifo_lock.c src/compositor/kira_expose_mica.c src/common/kira_visitrim.c src/compositor/kira_scanout_ark.c src/compositor/kira_ai_shell_gate.c src/compositor/kira_spatial_strip.c src/compositor/kira_syncobj.c src/compositor/kira_scene_veil.c src/common/kira_crypto.c src/compositor/kira_clip_damage.c src/compositor/kira_focus_vault.c src/compositor/kira_color_pipe.c src/compositor/kira_glass_budget.c src/compositor/kira_aluminium_shell.c src/compositor/kira_folio_pin.c src/compositor/kira_signpost_ring.c src/compositor/kira_w42_t2_bridge.c src/compositor/kira_w42_render_polish.c src/compositor/kira_t2_comp_wiring.c src/compositor/kira_w45_iosurface.c src/compositor/kira_w45_coreaudio_hal.c src/compositor/kira_w45_continuity.c src/compositor/kira_w45_android_input.c src/compositor/kira_w45_t2_bridge.c src/compositor/kira_w45_render_polish.c src/compositor/kira_font_atlas.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Wl,-z,now -Wl,--gc-sections $^ -lm -o $@

build/kira-ctl: src/ctl/kira_ctl_main.c src/common/kira_vk.c src/common/kira_proc_maps.c src/common/kira_ipc.c src/common/kira_wine.c src/common/kira_tpm2.c src/common/kira_acpi.c src/common/kira_crash.c src/common/kira_ota.c src/common/kira_mseal.c src/common/kira_capsule.c src/common/kira_rescue16k.c src/common/kira_kabi612.c src/common/kira_net_iso.c src/common/kira_crashpoint.c src/ctl/kira_csrdv.c src/ctl/kira_empop.c src/common/kira_ed25519.c src/common/kira_quorum_probe.c src/common/kira_lease_seal.c src/common/kira_mglru_psi.c src/common/kira_worm_ratchet.c src/common/kira_visitrim.c src/common/kira_crypto.c src/ctl/kira_scx_watch.c src/ctl/kira_scx_guard.c src/init/kira_darling_mach.c src/init/kira_net_policy_fd.c src/pkg/kira_trust_chain.c src/ctl/kira_w41_t1_ctl_bridge.c src/init/kira_seclave_vault.c src/init/kira_firmware_recovery.c src/init/kira_tcc_audit.c src/init/kira_mach_voucher.c src/ctl/kira_w45_t1_ctl_bridge.c src/init/kira_proc_sandbox.c src/init/kira_dev_tree.c src/common/kira_trace_ring.c src/common/kira_utf_nls.c src/init/kira_boot_handoff.c src/common/kira_pki_trust.c src/common/kira_clock_sched.c src/init/kira_blk_cache.c src/ctl/kira_t1_ctl_wiring.c src/common/kira_rundown.c src/init/kira_mach_cap.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Wl,-z,now -Wl,--gc-sections $^ -o $@

test: all
	./build/kira-init --selftest
	./build/kira-ai --selftest
	./build/kira-run --selftest
	./build/kira-pkg --selftest
	./build/kira-ctl --selftest
	./build/kira-compositor

qa:
	/bin/bash $(CURDIR)/scripts/kira-qa-suite.sh

bench: all
	/bin/bash $(CURDIR)/scripts/kira-bench.sh

clean:
	rm -rf build

pgo-gen: clean
	$(MAKE) CFLAGS="$(CFLAGS) -fprofile-generate=build/pgo" all

pgo-use:
	$(MAKE) CFLAGS="$(CFLAGS) -fprofile-use=build/pgo -fprofile-correction" all

size: $(BINS)
	@size -B $(BINS)
	@stat -c '%8s  %n' $(BINS) | awk '{sum+=$$1; print} END {printf "%8d  TOTAL (%.3f MiB)\n", sum, sum/1048576.0}'

audit-reachability: $(BINS)
	/bin/bash $(CURDIR)/scripts/kira-audit-reachability.sh $(AUDIT_FLAGS)


security-audit: all
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -Iinclude \
		tests/security/test_parser_fuzz_audit.c src/common/kira_elf.c src/runtime/win32/kira_pe.c \
		src/runtime/apple/kira_macho.c src/runtime/apple/kira_plist.c src/runtime/apple/kira_dyld4_fixups.c \
		src/runtime/android/kira_dex.c src/pkg/kira_tar.c src/pkg/kira_zip.c src/pkg/kira_x509.c \
		src/pkg/kira_http.c src/pkg/kira_dns.c src/pkg/kira_toml.c src/compositor/kira_jpeg.c \
		src/compositor/kira_svg.c src/ai/kira_gguf.c src/ai/kira_jsonrpc.c src/common/kira_crypto.c \
		src/common/kira_utf8.c -lm -o build/kira-parser-fuzz-asan
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./build/kira-parser-fuzz-asan
	rm -f build/kira-parser-fuzz-asan
	/bin/bash $(CURDIR)/scripts/kira-security-gate.sh

help:
	@echo "KiraOS v0.1.0-alpha Build Targets:"
	@echo "  make -j$$(nproc)   Build all 6 pure-C11 binaries"
	@echo "  make test         Run built-in binary selftests"
	@echo "  make qa           Run full unit + script + security QA harness"
	@echo "  make bench        Run micro-benchmarks"
	@echo "  make size         Print ELF section & total footprint summary"
	@echo "  make audit-reachability  Audit live vs ghost-linked modules across all 6 binaries"
	@echo "  make clean        Remove build artifacts"

proof-check:
	@/bin/bash $(CURDIR)/scripts/kira-local-batch.sh

KERNEL_CFLAGS := -std=c11 -O2 -ffreestanding -nostdlib -fno-builtin -mno-red-zone -mcmodel=kernel -fno-pie -mno-mmx -mno-sse -mno-sse2 -mgeneral-regs-only -fno-stack-protector -fno-omit-frame-pointer -fno-asynchronous-unwind-tables -fno-unwind-tables -fcf-protection=none -ffunction-sections -fdata-sections -Wall -Wextra -Werror -Wvla -Iinclude -Ikernel/include
KERNEL_LDFLAGS := -nostdlib -no-pie -Wl,-T,kernel/linker.ld -Wl,-z,max-page-size=0x1000 -Wl,-z,common-page-size=0x1000 -Wl,-z,noexecstack -Wl,--gc-sections -Wl,--build-id=none -Wl,--orphan-handling=error
KERNEL_GFX_SRCS := kernel/gfx/kira_fb.c kernel/gfx/kira_font8x16.c kernel/gfx/kira_theme.c kernel/gfx/kira_wm.c kernel/gfx/kira_login.c kernel/gfx/kira_installer.c
KERNEL_SRCS := kernel/arch/x86_64/entry.S kernel/core/kstring.c kernel/arch/x86_64/gdt.c kernel/mm/pmm_vmm.c kernel/arch/x86_64/idt_fault.c kernel/hv/kira_ept.c kernel/hv/kira_hv_core.c kernel/core/kira_ksched.c $(KERNEL_GFX_SRCS) kernel/exec/kira_kexec.c kernel/kmain.c
KERNEL_HOST_SRCS := kernel/arch/x86_64/gdt.c kernel/mm/pmm_vmm.c kernel/arch/x86_64/idt_fault.c kernel/hv/kira_ept.c kernel/hv/kira_hv_core.c kernel/core/kira_ksched.c $(KERNEL_GFX_SRCS) kernel/exec/kira_kexec.c kernel/kmain.c

.PHONY: kernel test-kernel

kernel: build/kira-kernel.elf

build/kira-kernel.elf: $(KERNEL_SRCS) kernel/linker.ld
	@mkdir -p build
	$(CC) $(KERNEL_CFLAGS) $(KERNEL_LDFLAGS) $(KERNEL_SRCS) -o $@

test-kernel:
	@mkdir -p build
	$(CC) -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -DKIRA_KERNEL_HOST_TEST=1 -Wvla -Wall -Wextra -Werror -Iinclude -Ikernel/include tests/kernel/test_kernel_core.c $(KERNEL_HOST_SRCS) -o build/test-kernel-core
	./build/test-kernel-core
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -DKIRA_KERNEL_HOST_TEST=1 -Wvla -Wall -Wextra -Werror -Iinclude -Ikernel/include tests/kernel/test_kernel_core.c $(KERNEL_HOST_SRCS) -o build/test-kernel-core-asan
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./build/test-kernel-core-asan
	$(CC) -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -DKIRA_KERNEL_HOST_TEST=1 -Wvla -Wall -Wextra -Werror -Iinclude -Ikernel/include tests/kernel/test_kernel_gfx.c $(KERNEL_GFX_SRCS) -o build/test-kernel-gfx
	./build/test-kernel-gfx
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -DKIRA_KERNEL_HOST_TEST=1 -Wvla -Wall -Wextra -Werror -Iinclude -Ikernel/include tests/kernel/test_kernel_gfx.c $(KERNEL_GFX_SRCS) -o build/test-kernel-gfx-asan
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./build/test-kernel-gfx-asan
	$(CC) -std=c11 -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -DKIRA_KERNEL_HOST_TEST=1 -Wvla -Wall -Wextra -Werror -Iinclude -Ikernel/include tests/kernel/test_kernel_kexec.c kernel/exec/kira_kexec.c kernel/mm/pmm_vmm.c -o build/test-kernel-kexec
	./build/test-kernel-kexec
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -DKIRA_KERNEL_HOST_TEST=1 -Wvla -Wall -Wextra -Werror -Iinclude -Ikernel/include tests/kernel/test_kernel_kexec.c kernel/exec/kira_kexec.c kernel/mm/pmm_vmm.c -o build/test-kernel-kexec-asan
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./build/test-kernel-kexec-asan
	rm -f build/test-kernel-core build/test-kernel-core-asan build/test-kernel-gfx build/test-kernel-gfx-asan build/test-kernel-kexec build/test-kernel-kexec-asan

.PHONY: test-exec
test-exec:
	@mkdir -p build
	@set -e; for pair in \
	  "test_exec_elf64:src/runtime/exec/kira_exec_elf64.c" \
	  "test_exec_pe64:src/runtime/exec/kira_exec_pe64.c" \
	  "test_exec_macho64:src/runtime/exec/kira_exec_macho64.c" \
	  "test_exec_dex_vm:src/runtime/exec/kira_exec_dex_vm.c" \
	  "test_exec_ipa:src/runtime/exec/kira_exec_ipa.c" \
	  "test_exec_sandbox:src/runtime/exec/kira_exec_sandbox.c" \
	  "test_exec_abi_bridge:src/runtime/exec/kira_exec_abi_bridge.c" \
	  "test_exec_dispatch:src/runtime/exec/kira_exec_dispatch.c"; do \
	    t=$${pair%%:*}; s=$${pair#*:}; \
	    $(CC) -std=c11 -O2 -D_GNU_SOURCE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Wstack-usage=65536 -Iinclude tests/runtime/$$t.c $$s -o build/$$t; \
	    ./build/$$t; \
	    $(CC) -std=c11 -O1 -g -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer -Wvla -Wall -Wextra -Werror -Iinclude tests/runtime/$$t.c $$s -o build/$$t-asan; \
	    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./build/$$t-asan; \
	    rm -f build/$$t build/$$t-asan; \
	done
	$(CC) -std=c11 -O2 -D_GNU_SOURCE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Wstack-usage=65536 -Iinclude tests/runtime/test_runtime_parsers_adversarial.c src/common/kira_elf.c src/runtime/win32/kira_pe.c src/runtime/apple/kira_macho.c src/runtime/android/kira_dex.c -o build/test_runtime_adv && ./build/test_runtime_adv
	$(CC) -std=c11 -O1 -g -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer -Wvla -Wall -Wextra -Werror -Iinclude tests/runtime/test_runtime_parsers_adversarial.c src/common/kira_elf.c src/runtime/win32/kira_pe.c src/runtime/apple/kira_macho.c src/runtime/android/kira_dex.c -o build/test_runtime_adv-asan && ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./build/test_runtime_adv-asan
	rm -f build/test_runtime_adv build/test_runtime_adv-asan
	$(CC) -std=c11 -O2 -D_GNU_SOURCE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror -Wstack-usage=65536 -Iinclude tests/runtime/test_defensive_format_regressions.c src/common/kira_elf.c src/runtime/win32/kira_pe.c src/runtime/apple/kira_macho.c src/runtime/android/kira_apk.c src/runtime/apple/kira_ipa.c -o build/test_defensive_fmt && ./build/test_defensive_fmt
	$(CC) -std=c11 -O1 -g -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer -Wvla -Wall -Wextra -Werror -Iinclude tests/runtime/test_defensive_format_regressions.c src/common/kira_elf.c src/runtime/win32/kira_pe.c src/runtime/apple/kira_macho.c src/runtime/android/kira_apk.c src/runtime/apple/kira_ipa.c -o build/test_defensive_fmt-asan && ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./build/test_defensive_fmt-asan
	rm -f build/test_defensive_fmt build/test_defensive_fmt-asan

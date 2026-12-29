// Copyright 2026 JiePower Browser Contributors (MIT License).
// Core C++ stealth fingerprint configuration singleton for JiePower-Chromium (Chromium 148+).
// Loaded once from `<user-data-dir>/jiepower_fp.json` (and propagated to sandboxed child
// processes via inherited read-only environment -- zero `--fingerprint=*` CLI flag exposure).

#ifndef JIEPOWER_STEALTH_CONFIG_H_
#define JIEPOWER_STEALTH_CONFIG_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

namespace jiepower {

struct WebGLPersona {
  std::string vendor;
  std::string renderer;
  uint32_t max_texture_size = 16384;
  uint32_t max_renderbuffer_size = 16384;
  uint32_t max_vertex_attribs = 16;
  uint32_t max_combined_texture_units = 32;
};

struct WebGPUPersona {
  // "match-webgl" | "real" | "disable"
  std::string mode = "match-webgl";
  std::string vendor;        // e.g. "nvidia", "amd", "intel", "apple"
  std::string architecture;  // e.g. "ada-lovelace", "rdna-3", "gen-12lp"
  std::string device;        // e.g. "geforce-rtx-4060"
  std::string description;   // Aligned with WebGL renderer string
};

struct WebRTCConfig {
  // "replace" | "proxy" | "disable" | "real"
  std::string mode = "replace";
  std::string public_ip;
  std::string local_ip = "192.168.1.105";
};

struct GeolocationConfig {
  // "auto" | "custom" | "block"
  std::string mode = "auto";
  bool has_coords = false;
  double latitude = 0.0;
  double longitude = 0.0;
  double accuracy = 35.0;
};

struct SpeechVoiceSpec {
  std::string name;
  std::string lang;
  bool local_service = true;
  bool is_default = false;
};

struct MediaDevicesConfig {
  // "noise" | "real"
  std::string mode = "noise";
  uint32_t seed = 0;
  uint32_t audio_inputs = 1;
  uint32_t audio_outputs = 1;
  uint32_t video_inputs = 1;
};

struct FingerprintConfig {
  bool loaded = false;
  uint32_t seed = 0;
  std::string environment_id;
  std::string brand = "Chrome";
  std::string brand_version = "148.0.7778.215";
  std::string os = "windows";
  std::string os_type = "pc";  // "pc" | "android" | "ios"
  std::string platform = "Win32";
  std::string platform_version = "15.0.0";
  std::string language = "en-US";
  std::vector<std::string> languages;
  std::string timezone = "America/New_York";
  uint32_t hardware_concurrency = 8;
  uint32_t device_memory = 8;  // Strictly capped at 8 GB per W3C / real Chrome spec
  uint32_t viewport_width = 1920;
  uint32_t viewport_height = 1080;
  double device_scale_factor = 1.0;

  WebGLPersona webgl;
  WebGPUPersona webgpu;

  // "edge-aware" (sub-pixel anti-alias only, 0 solid-fill alteration) | "safe" (off) | "noise"
  std::string canvas_mode = "edge-aware";
  bool canvas_noise = true;
  bool audio_noise = true;
  bool client_rects_noise = true;

  bool font_protection = true;
  std::unordered_set<std::string> font_whitelist_lower;

  WebRTCConfig webrtc;

  bool port_scan_protection = true;
  bool block_loopback = true;
  bool block_private_ranges = true;
  std::unordered_set<uint16_t> port_scan_whitelist;

  GeolocationConfig geolocation;
  MediaDevicesConfig media_devices;
  std::string speech_voices_mode = "auto";
  std::vector<SpeechVoiceSpec> speech_voices;

  // Deterministic virtual disk quota in bytes (default ~10 GiB realistic browser quota)
  uint64_t storage_quota_bytes = 10ULL * 1024ULL * 1024ULL * 1024ULL;
};

class StealthConfig {
 public:
  // Heap-allocated singleton avoids Chromium -Werror,-Wexit-time-destructors cleanly.
  static StealthConfig& GetInstance();

  // Loads `<user_data_dir>/jiepower_fp.json` once during browser startup (UTF-8 path safe).
  bool LoadFromUserDataDir(const std::string& user_data_dir_utf8);

  // Loads directly from raw JSON payload (used by sandboxed Renderer / Network utility
  // child processes via inherited JIEPOWER_FP_INTERNAL_JSON -- zero CLI flag exposure).
  bool LoadFromJsonString(const std::string& raw_json);

  // Returns serialized JSON for propagation to child processes.
  const std::string& raw_json() const { return raw_json_; }
  const FingerprintConfig& config() const { return config_; }
  bool IsLoaded() const { return config_.loaded; }

  // Resets config (unit tests only).
  void ResetForTesting();

  // Patch 002 (Canvas): Edge-aware deterministic sub-pixel perturbation on RGBA8888/BGRA8888 buffer.
  // CRITICAL: Strictly skips uniform solid regions AND crisp 2-color integer fillRect() edges,
  // hashes global canvas coordinates (origin_x + x, origin_y + y) for sub-rect readback parity,
  // maps BGRA/RGBA channels identically so toDataURL() === getImageData(), and preserves premul alpha!
  size_t ApplyEdgeAwareCanvasNoise(uint8_t* rgba,
                                   uint32_t width,
                                   uint32_t height,
                                   uint32_t row_stride_bytes,
                                   int32_t origin_x = 0,
                                   int32_t origin_y = 0,
                                   bool is_bgra = false,
                                   bool is_premul = false) const;

  // Patch 002 (WebGPU): Derives coherent GPUAdapterInfo aligned with WebGL persona.
  static WebGPUPersona DeriveWebGPUFromWebGL(const WebGLPersona& webgl,
                                             const std::string& mode);

  // Patch 003 (Fonts): Returns true if the font family is allowed under OS whitelist.
  bool IsFontAllowed(const std::string& family_name) const;

  // Patch 004 (WebRTC): Rewrites ICE candidate IP when mode == "replace".
  std::optional<std::string> RewriteWebRTCIp(const std::string& original_ip,
                                             bool is_host_candidate) const;

  // Patch 004 (WebRTC): Rewrites an ICE candidate line (`candidate:...` or `a=candidate:...`),
  // replacing host LAN IP, srflx/prflx/relay public IP, and `raddr` private IP in place.
  // Returns std::nullopt if no rewrite applies, or empty string if mode == "disable".
  std::optional<std::string> RewriteWebRTCCandidateLine(
      const std::string& candidate_line) const;

  // Patch 004 (WebRTC): Rewrites an entire SDP session blob (`c=IN IP4 ...` and all `a=candidate:` lines).
  std::optional<std::string> RewriteWebRTCSdp(const std::string& sdp) const;

  // Patch 005 (Port Scan): Returns true if cross-origin HTTP/WebSocket request to
  // target_host:target_port should be blocked as a localhost / RFC-1918 port scan.
  bool ShouldBlockPortScan(const std::string& initiator_host,
                           const std::string& target_host,
                           uint16_t target_port = 0) const;

  // Patch 006 (Audio): Applies tiny deterministic sub-audible perturbation to float PCM samples.
  void ApplyAudioBufferNoise(float* samples,
                             size_t sample_count,
                             uint32_t channel_index) const;

  // Deterministic noise offset in [-amplitude, +amplitude] derived from seed + domain + index.
  double DeterministicNoise(uint64_t domain_salt,
                            uint64_t element_index,
                            double amplitude) const;

  // Deterministic 64-char hex device ID for MediaDevices (Patch 006).
  std::string DeterministicMediaDeviceId(const std::string& kind,
                                         uint32_t index) const;

 private:
  StealthConfig() = default;
  FingerprintConfig config_;
  std::string raw_json_;
};

}  // namespace jiepower

#endif  // JIEPOWER_STEALTH_CONFIG_H_

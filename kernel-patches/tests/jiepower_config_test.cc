// Copyright 2026 JiePower Browser Contributors (MIT License).
// Standalone C++20 unit test suite for JiePower-Chromium stealth core (all 4 pillars).

#include "jiepower_config.h"

#include <cassert>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using jiepower::StealthConfig;

static void TestPillar1ZeroArgvProfileLoadAndUtf8Path() {
  namespace fs = std::filesystem;
  auto tmp_dir = fs::temp_directory_path() / fs::path(u8"jiepower_test_中文环境_utf8");
  fs::create_directories(tmp_dir);
  auto fp_file = tmp_dir / "jiepower_fp.json";
  {
    std::ofstream ofs(fp_file, std::ios::binary);
    ofs << R"JP({"seed":300003,"environmentId":"env-zero-argv","deviceMemory":16,"hardwareConcurrency":12,"canvasMode":"edge-aware"})JP";
  }

  auto& sc = StealthConfig::GetInstance();
  sc.ResetForTesting();
  std::u8string u8_dir = tmp_dir.u8string();
  std::string dir_utf8(u8_dir.begin(), u8_dir.end());
  assert(sc.LoadFromUserDataDir(dir_utf8));
  assert(sc.IsLoaded());
  assert(sc.config().seed == 300003);
  assert(sc.config().environment_id == "env-zero-argv");
  assert(sc.config().hardware_concurrency == 12);
  assert(sc.config().device_memory == 8);  // W3C cap

  // Verify raw_json() round-trip into sandboxed child process (zero CLI flags!)
  std::string propagated = sc.raw_json();
  assert(!propagated.empty());
  sc.ResetForTesting();
  assert(!sc.IsLoaded());
  assert(sc.LoadFromJsonString(propagated));
  assert(sc.config().seed == 300003);

  std::error_code ec;
  fs::remove_all(tmp_dir, ec);
}

static void TestPillar2EdgeAwareCanvasZeroSolidAlteration() {
  auto& sc = StealthConfig::GetInstance();
  sc.ResetForTesting();
  assert(sc.LoadFromJsonString(
      R"({"seed":1680209779,"canvasMode":"edge-aware","deviceMemory":32})"));
  assert(sc.config().device_memory == 8);

  // 1. Solid 16x16 fillRect MUST have ZERO altered pixels (passes Cloudflare/CreepJS solid-fill trap!)
  std::vector<uint8_t> solid(16 * 16 * 4);
  for (size_t i = 0; i < solid.size(); i += 4) {
    solid[i] = 100;
    solid[i + 1] = 150;
    solid[i + 2] = 200;
    solid[i + 3] = 255;
  }
  size_t solid_changed = sc.ApplyEdgeAwareCanvasNoise(solid.data(), 16, 16, 16 * 4);
  assert(solid_changed == 0);
  for (size_t i = 0; i < solid.size(); i += 4) {
    assert(solid[i] == 100 && solid[i + 1] == 150 && solid[i + 2] == 200 &&
           solid[i + 3] == 255);
  }

  // 1b. Crisp 2-color integer fillRect boundary must ALSO have 0 altered pixels!
  std::vector<uint8_t> two_color(16 * 16 * 4, 255);
  for (uint32_t y = 0; y < 16; ++y) {
    for (uint32_t x = 0; x < 16; ++x) {
      size_t o = (y * 16 + x) * 4;
      bool inside = (x >= 4 && x < 12 && y >= 4 && y < 12);
      two_color[o] = inside ? 20 : 240;
      two_color[o + 1] = inside ? 40 : 240;
      two_color[o + 2] = inside ? 60 : 240;
      two_color[o + 3] = 255;
    }
  }
  assert(sc.ApplyEdgeAwareCanvasNoise(two_color.data(), 16, 16, 16 * 4) == 0);

  // 2. Anti-aliased gradient / text bitmap produces deterministic seed-unique output + BGRA/RGBA parity!
  auto make_aa_bitmap = []() {
    std::vector<uint8_t> img(64 * 32 * 4, 255);
    for (uint32_t y = 0; y < 32; ++y) {
      for (uint32_t x = 0; x < 64; ++x) {
        size_t o = (y * 64 + x) * 4;
        img[o] = static_cast<uint8_t>((x * 4) & 0xFF);
        img[o + 1] = static_cast<uint8_t>((y * 8) & 0xFF);
        img[o + 2] = static_cast<uint8_t>(((x + y) * 3) & 0xFF);
        img[o + 3] = 255;
      }
    }
    return img;
  };

  auto aa1 = make_aa_bitmap();
  auto aa2 = make_aa_bitmap();
  size_t c1 = sc.ApplyEdgeAwareCanvasNoise(aa1.data(), 64, 32, 64 * 4);
  size_t c2 = sc.ApplyEdgeAwareCanvasNoise(aa2.data(), 64, 32, 64 * 4);
  assert(c1 > 0 && c1 == c2);
  assert(aa1 == aa2);

  // Different seed produces distinct hash
  sc.ResetForTesting();
  assert(sc.LoadFromJsonString(R"({"seed":99887766,"canvasMode":"edge-aware"})"));
  auto aa3 = make_aa_bitmap();
  size_t c3 = sc.ApplyEdgeAwareCanvasNoise(aa3.data(), 64, 32, 64 * 4);
  assert(c3 > 0);
  assert(aa3 != aa1);

  // "safe" mode disables canvas noise completely
  sc.ResetForTesting();
  assert(sc.LoadFromJsonString(R"({"seed":99887766,"canvasMode":"safe"})"));
  auto aa4 = make_aa_bitmap();
  assert(sc.ApplyEdgeAwareCanvasNoise(aa4.data(), 64, 32, 64 * 4) == 0);
}

static void TestPillar3NativeWebRTCReplaceAndSdpRewrite() {
  auto& sc = StealthConfig::GetInstance();
  sc.ResetForTesting();
  assert(sc.LoadFromJsonString(
      R"JP({"seed":424242,"webrtcMode":"replace","publicIp":"198.51.100.42","localIp":"192.168.18.77"})JP"));

  // Address-level rewrite
  auto pub = sc.RewriteWebRTCIp("203.0.113.5", false);
  auto host = sc.RewriteWebRTCIp("192.168.0.2", true);
  assert(pub.has_value() && *pub == "198.51.100.42");
  assert(host.has_value() && *host == "192.168.18.77");

  // WebRTC mDNS .local must NOT be rewritten (preserves address vs candidate parity)
  auto mdns = sc.RewriteWebRTCIp("a1b2c3d4-5678.local", true);
  assert(!mdns.has_value());

  // ICE candidate line rewrite (typ host)
  auto host_line = sc.RewriteWebRTCCandidateLine(
      "candidate:842163049 1 udp 2122260223 10.0.0.15 54321 typ host generation 0");
  assert(host_line.has_value());
  assert(host_line->find("192.168.18.77") != std::string::npos);
  assert(host_line->find("10.0.0.15") == std::string::npos);

  // ICE candidate line rewrite (typ srflx + raddr)
  auto srflx_line = sc.RewriteWebRTCCandidateLine(
      "candidate:123456 1 udp 1686052607 203.0.113.99 51234 typ srflx raddr 10.0.0.15 rport 54321 generation 0");
  assert(srflx_line.has_value());
  assert(srflx_line->find("198.51.100.42") != std::string::npos);
  assert(srflx_line->find("raddr 192.168.18.77") != std::string::npos);
  assert(srflx_line->find("203.0.113.99") == std::string::npos);
  assert(srflx_line->find("10.0.0.15") == std::string::npos);

  // Full SDP rewrite (c=IN IP4 + a=candidate:)
  std::string raw_sdp =
      "v=0\r\n"
      "o=- 12345 2 IN IP4 127.0.0.1\r\n"
      "c=IN IP4 203.0.113.99\r\n"
      "a=candidate:1 1 udp 2122260223 10.0.0.15 54321 typ host\r\n"
      "a=candidate:2 1 udp 1686052607 203.0.113.99 51234 typ srflx raddr 10.0.0.15 rport 54321\r\n";
  auto new_sdp = sc.RewriteWebRTCSdp(raw_sdp);
  assert(new_sdp.has_value());
  assert(new_sdp->find("c=IN IP4 198.51.100.42\r\n") != std::string::npos);
  assert(new_sdp->find("203.0.113.99") == std::string::npos);
  assert(new_sdp->find("10.0.0.15") == std::string::npos);
  assert(new_sdp->find("192.168.18.77") != std::string::npos);

  // Disable mode strips candidate lines cleanly
  sc.ResetForTesting();
  assert(sc.LoadFromJsonString(R"JP({"seed":424242,"webrtcMode":"disable"})JP"));
  auto stripped = sc.RewriteWebRTCSdp(raw_sdp);
  assert(stripped.has_value());
  assert(stripped->find("a=candidate:") == std::string::npos);
}

static void TestPillar4PortScanAndWebGPUAndAudio() {
  auto& sc = StealthConfig::GetInstance();
  sc.ResetForTesting();
  assert(sc.LoadFromJsonString(
      R"JP({"seed":424242,"vendor":"Google Inc. (NVIDIA)","renderer":"ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)","whitelistPorts":"3000, 8080","blockLoopback":true,"blockPrivateRanges":true})JP"));

  // WebGPU aligned to WebGL RTX 4060 with real Chrome 148 privacy masking (empty device/description)
  assert(sc.config().webgpu.vendor == "nvidia");
  assert(sc.config().webgpu.architecture == "ada-lovelace");
  assert(sc.config().webgpu.device.empty());
  assert(sc.config().webgpu.description.empty());

  // Port scan protection (HTTP + WebSocket) with RFC-1918 + IPv6 bracketed ULA + CGNAT + whitelist
  assert(sc.ShouldBlockPortScan("shop.amazon.com", "127.0.0.1", 9222));
  assert(sc.ShouldBlockPortScan("shop.amazon.com", "localhost", 54345));
  assert(sc.ShouldBlockPortScan("shop.amazon.com", "[::1]", 9222));
  assert(sc.ShouldBlockPortScan("shop.amazon.com", "[fc00::1]", 443));
  assert(sc.ShouldBlockPortScan("shop.amazon.com", "[::ffff:127.0.0.1]", 8081));
  assert(sc.ShouldBlockPortScan("shop.amazon.com", "100.64.1.2", 80));
  assert(sc.ShouldBlockPortScan("shop.amazon.com", "172.16.0.5", 443));
  assert(sc.ShouldBlockPortScan("shop.amazon.com", "192.168.1.1", 80));
  assert(sc.ShouldBlockPortScan("shop.amazon.com", "fe80::1", 80));
  assert(!sc.ShouldBlockPortScan("shop.amazon.com", "172.32.0.5", 443));  // Public IP
  assert(!sc.ShouldBlockPortScan("shop.amazon.com", "fcdn.example.com", 443));  // Normal domain starting with fc
  assert(!sc.ShouldBlockPortScan("shop.amazon.com", "127.0.0.1", 3000));  // Whitelisted port
  assert(!sc.ShouldBlockPortScan("localhost", "127.0.0.1", 9222));        // Same-host dev allowed
  assert(!sc.ShouldBlockPortScan("", "127.0.0.1", 54345));                // Browser-internal / empty initiator allowed

  // Deterministic 64-char MediaDeviceId & Audio non-periodic silence-safe perturbation
  std::string id_a = sc.DeterministicMediaDeviceId("audioinput", 0);
  std::string id_b = sc.DeterministicMediaDeviceId("audioinput", 0);
  std::string id_c = sc.DeterministicMediaDeviceId("videoinput", 0);
  assert(id_a.size() == 64 && id_a == id_b && id_a != id_c);

  std::vector<float> silence(64, 0.0f);
  sc.ApplyAudioBufferNoise(silence.data(), silence.size(), 0);
  for (float v : silence) assert(v == 0.0f);  // Digital silence untouched!

  std::vector<float> pcm(256, 0.25f);
  sc.ApplyAudioBufferNoise(pcm.data(), pcm.size(), 0);
  int touched = 0;
  for (float v : pcm) {
    if (std::fabs(v - 0.25f) > 0.0f) {
      assert(std::fabs(v - 0.25f) < 1e-5f);
      ++touched;
    }
  }
  assert(touched > 0 && touched < 256);
}

int main() {
  TestPillar1ZeroArgvProfileLoadAndUtf8Path();
  TestPillar2EdgeAwareCanvasZeroSolidAlteration();
  TestPillar3NativeWebRTCReplaceAndSdpRewrite();
  TestPillar4PortScanAndWebGPUAndAudio();
  std::cout << "[PASS] All 4 JiePower-Chromium C++20 stealth pillars passed!" << std::endl;
  return 0;
}

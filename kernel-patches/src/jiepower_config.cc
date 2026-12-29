// Copyright 2026 JiePower Browser Contributors (MIT License).
// Production C++20 stealth config & anti-detect primitives for JiePower-Chromium (Chromium 148+).
// Compiles both in-tree inside Chromium 148 (`base::JSONReader::ReadDict` + `base::DictValue`)
// and standalone for MSVC `/W4 /WX` unit tests.

#include "jiepower_config.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>

#if defined(CHROMIUM_BUILD) || defined(COMPONENT_BUILD)
#include "base/json/json_reader.h"
#include "base/values.h"
#endif

namespace jiepower {

namespace {

std::string ToLowerAscii(const std::string& input) {
  std::string out = input;
  std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return out;
}

std::string StripBracketsAndLower(const std::string& host) {
  std::string h = ToLowerAscii(host);
  if (h.size() >= 2 && h.front() == '[' && h.back() == ']') {
    h = h.substr(1, h.size() - 2);
  }
  while (!h.empty() && h.back() == '.') {
    h.pop_back();
  }
  return h;
}

bool IsLoopbackHost(const std::string& host_lower) {
  return host_lower == "localhost" || host_lower == "127.0.0.1" ||
         host_lower == "::1" || host_lower == "::" ||
         host_lower == "::ffff:127.0.0.1" || host_lower == "0.0.0.0" ||
         host_lower.rfind("127.", 0) == 0 || host_lower.rfind("0.", 0) == 0 ||
         (host_lower.size() > 10 &&
          host_lower.compare(host_lower.size() - 10, 10, ".localhost") == 0);
}

bool IsPrivateNetworkHost(const std::string& host_lower) {
  if (host_lower.rfind("192.168.", 0) == 0 ||
      host_lower.rfind("10.", 0) == 0 ||
      host_lower.rfind("169.254.", 0) == 0 ||
      host_lower.rfind("fe80:", 0) == 0 ||
      host_lower.rfind("::ffff:192.168.", 0) == 0 ||
      host_lower.rfind("::ffff:10.", 0) == 0) {
    return true;
  }
  // IPv6 ULA fc00::/7 (must contain ':' to avoid matching normal domains like fcdn.com)
  if ((host_lower.rfind("fc", 0) == 0 || host_lower.rfind("fd", 0) == 0) &&
      host_lower.find(':') != std::string::npos) {
    return true;
  }
  // CGNAT 100.64.0.0/10 (100.64.x.x .. 100.127.x.x)
  if (host_lower.rfind("100.", 0) == 0) {
    size_t dot2 = host_lower.find('.', 4);
    if (dot2 != std::string::npos && dot2 > 4 && dot2 <= 7) {
      int second_octet = std::atoi(host_lower.substr(4, dot2 - 4).c_str());
      if (second_octet >= 64 && second_octet <= 127) {
        return true;
      }
    }
  }
  // Exact RFC-1918 172.16.0.0/12 check (172.16.x.x .. 172.31.x.x)
  if (host_lower.rfind("172.", 0) == 0) {
    size_t dot2 = host_lower.find('.', 4);
    if (dot2 != std::string::npos && dot2 > 4 && dot2 <= 6) {
      int second_octet = std::atoi(host_lower.substr(4, dot2 - 4).c_str());
      if (second_octet >= 16 && second_octet <= 31) {
        return true;
      }
    }
  }
  return false;
}

bool LooksLikeIpv4OrIpv6Literal(const std::string& token) {
  if (token.empty()) return false;
  if (token.find(':') != std::string::npos) return true;  // IPv6 literal
  int dots = 0;
  for (unsigned char c : token) {
    if (c == '.') {
      ++dots;
    } else if (!std::isdigit(c)) {
      return false;
    }
  }
  return dots == 3;
}

uint64_t SplitMix64(uint64_t x) {
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

uint32_t ClampDeviceMemoryGb(uint32_t raw_gb) {
  // W3C Device Memory spec & real Google Chrome cap navigator.deviceMemory at 8 GB
  if (raw_gb <= 1) return 1;
  if (raw_gb <= 2) return 2;
  if (raw_gb <= 4) return 4;
  return 8;
}

void ParsePortWhitelist(const std::string& csv,
                        std::unordered_set<uint16_t>& out) {
  out.clear();
  std::stringstream ss(csv);
  std::string item;
  while (std::getline(ss, item, ',')) {
    size_t start = item.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) continue;
    int port = std::atoi(item.c_str() + start);
    if (port > 0 && port <= 65535) {
      out.insert(static_cast<uint16_t>(port));
    }
  }
}

std::vector<std::string> SplitWhitespaceTokens(const std::string& line) {
  std::vector<std::string> tokens;
  std::istringstream iss(line);
  std::string tok;
  while (iss >> tok) {
    tokens.push_back(std::move(tok));
  }
  return tokens;
}

std::string JoinWithSpace(const std::vector<std::string>& tokens) {
  std::string out;
  for (size_t i = 0; i < tokens.size(); ++i) {
    if (i > 0) out.push_back(' ');
    out += tokens[i];
  }
  return out;
}

#if !defined(CHROMIUM_BUILD) && !defined(COMPONENT_BUILD)
// Minimal standalone JSON field extractors so the exact same C++ module can be
// compiled and unit-tested outside a full Chromium tree with MSVC / Clang / GCC.
std::optional<std::string> ExtractJsonString(const std::string& json,
                                             const std::string& key) {
  std::string needle = "\"" + key + "\"";
  size_t pos = json.find(needle);
  if (pos == std::string::npos) return std::nullopt;
  pos = json.find(':', pos + needle.size());
  if (pos == std::string::npos) return std::nullopt;
  pos = json.find('"', pos + 1);
  if (pos == std::string::npos) return std::nullopt;
  ++pos;
  std::string val;
  while (pos < json.size() && json[pos] != '"') {
    if (json[pos] == '\\' && pos + 1 < json.size()) {
      ++pos;
    }
    val.push_back(json[pos++]);
  }
  return val;
}

std::optional<double> ExtractJsonNumber(const std::string& json,
                                        const std::string& key) {
  std::string needle = "\"" + key + "\"";
  size_t pos = json.find(needle);
  if (pos == std::string::npos) return std::nullopt;
  pos = json.find(':', pos + needle.size());
  if (pos == std::string::npos) return std::nullopt;
  ++pos;
  while (pos < json.size() &&
         (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n' ||
          json[pos] == '\r')) {
    ++pos;
  }
  if (pos >= json.size() ||
      (!std::isdigit(static_cast<unsigned char>(json[pos])) &&
       json[pos] != '-')) {
    return std::nullopt;
  }
  return std::strtod(json.c_str() + pos, nullptr);
}

std::optional<bool> ExtractJsonBool(const std::string& json,
                                    const std::string& key) {
  std::string needle = "\"" + key + "\"";
  size_t pos = json.find(needle);
  if (pos == std::string::npos) return std::nullopt;
  pos = json.find(':', pos + needle.size());
  if (pos == std::string::npos) return std::nullopt;
  ++pos;
  while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) {
    ++pos;
  }
  if (json.compare(pos, 4, "true") == 0) return true;
  if (json.compare(pos, 5, "false") == 0) return false;
  return std::nullopt;
}
#endif

}  // namespace

StealthConfig& StealthConfig::GetInstance() {
  static StealthConfig* instance = new StealthConfig();
  return *instance;
}

void StealthConfig::ResetForTesting() {
  config_ = FingerprintConfig{};
  raw_json_.clear();
}

WebGPUPersona StealthConfig::DeriveWebGPUFromWebGL(const WebGLPersona& webgl,
                                                   const std::string& mode) {
  WebGPUPersona out;
  out.mode = mode.empty() ? "match-webgl" : mode;
  // Real Google Chrome 148+ Dawn WebGPU masks `device` and `description` to "" for privacy
  // and NEVER puts Chrome ANGLE/Direct3D11 strings in GPUAdapterInfo.description.
  out.device.clear();
  out.description.clear();

  const std::string lower_r = ToLowerAscii(webgl.renderer);
  const std::string lower_v = ToLowerAscii(webgl.vendor);

  if (lower_r.find("nvidia") != std::string::npos ||
      lower_v.find("nvidia") != std::string::npos) {
    out.vendor = "nvidia";
    if (lower_r.find("rtx 40") != std::string::npos) {
      out.architecture = "ada-lovelace";
    } else if (lower_r.find("rtx 30") != std::string::npos) {
      out.architecture = "ampere";
    } else if (lower_r.find("rtx 20") != std::string::npos ||
               lower_r.find("gtx 16") != std::string::npos) {
      out.architecture = "turing";
    } else {
      out.architecture = "pascal";
    }
  } else if (lower_r.find("amd") != std::string::npos ||
             lower_r.find("radeon") != std::string::npos) {
    out.vendor = "amd";
    out.architecture = lower_r.find("rx 7") != std::string::npos ? "rdna-3" : "rdna-2";
  } else if (lower_r.find("apple") != std::string::npos) {
    out.vendor = "apple";
    out.architecture = lower_r.find("m3") != std::string::npos ? "metal-3" : "metal-2";
  } else {
    out.vendor = "intel";
    out.architecture = "gen-12lp";
  }
  return out;
}

bool StealthConfig::LoadFromUserDataDir(const std::string& user_data_dir_utf8) {
  if (user_data_dir_utf8.empty()) return false;
  // Use C++20 char8_t path conversion so non-ASCII Windows directories (e.g. CJK usernames)
  // open reliably regardless of system ACP codepage.
  std::u8string u8_dir(user_data_dir_utf8.begin(), user_data_dir_utf8.end());
  std::filesystem::path fp_path = std::filesystem::path(u8_dir) / "jiepower_fp.json";

  std::ifstream ifs(fp_path, std::ios::binary);
  if (!ifs.is_open()) return false;
  std::ostringstream ss;
  ss << ifs.rdbuf();
  return LoadFromJsonString(ss.str());
}

bool StealthConfig::LoadFromJsonString(const std::string& raw) {
  if (raw.empty()) return false;
  raw_json_ = raw;
  config_ = FingerprintConfig{};

#if defined(CHROMIUM_BUILD) || defined(COMPONENT_BUILD)
  // Matches exact Chromium 148.0.7778.215 `base/json/json_reader.h` signature:
  // static std::optional<DictValue> ReadDict(std::string_view json, int options, ...);
  auto parsed = base::JSONReader::ReadDict(raw, base::JSON_PARSE_CHROMIUM_EXTENSIONS);
  if (!parsed.has_value()) return false;
  const base::DictValue& root = *parsed;

  config_.seed = static_cast<uint32_t>(root.FindInt("seed").value_or(0));
  if (const auto* v = root.FindString("environmentId")) config_.environment_id = *v;
  if (const auto* v = root.FindString("brand")) config_.brand = *v;
  if (const auto* v = root.FindString("brandVersion")) {
    if (!v->empty()) config_.brand_version = *v;
  }
  if (const auto* v = root.FindString("os")) config_.os = *v;
  if (const auto* v = root.FindString("osType")) config_.os_type = *v;
  if (const auto* v = root.FindString("platform")) config_.platform = *v;
  if (const auto* v = root.FindString("platformVersion")) config_.platform_version = *v;
  if (const auto* v = root.FindString("language")) config_.language = *v;
  if (const auto* list = root.FindList("languages")) {
    for (const auto& item : *list) {
      if (item.is_string()) config_.languages.push_back(item.GetString());
    }
  }
  if (const auto* v = root.FindString("timezone")) config_.timezone = *v;
  config_.hardware_concurrency =
      static_cast<uint32_t>(root.FindInt("hardwareConcurrency").value_or(8));
  config_.device_memory = ClampDeviceMemoryGb(
      static_cast<uint32_t>(root.FindInt("deviceMemory").value_or(8)));
  config_.device_scale_factor = root.FindDouble("deviceScaleFactor").value_or(1.0);

  if (const auto* vp = root.FindDict("viewport")) {
    config_.viewport_width = static_cast<uint32_t>(vp->FindInt("width").value_or(1920));
    config_.viewport_height = static_cast<uint32_t>(vp->FindInt("height").value_or(1080));
  }

  if (const auto* webgl = root.FindDict("webgl")) {
    if (const auto* v = webgl->FindString("vendor")) config_.webgl.vendor = *v;
    if (const auto* v = webgl->FindString("renderer")) config_.webgl.renderer = *v;
    if (const auto* params = webgl->FindDict("params")) {
      config_.webgl.max_texture_size =
          static_cast<uint32_t>(params->FindInt("maxTextureSize").value_or(16384));
      config_.webgl.max_renderbuffer_size =
          static_cast<uint32_t>(params->FindInt("maxRenderbufferSize").value_or(16384));
      config_.webgl.max_vertex_attribs =
          static_cast<uint32_t>(params->FindInt("maxVertexAttribs").value_or(16));
      config_.webgl.max_combined_texture_units = static_cast<uint32_t>(
          params->FindInt("maxCombinedTextureImageUnits").value_or(32));
    }
  }

  std::string webgpu_mode = "match-webgl";
  if (const auto* wg = root.FindDict("webgpu")) {
    if (const auto* m = wg->FindString("mode")) webgpu_mode = *m;
  }
  config_.webgpu = DeriveWebGPUFromWebGL(config_.webgl, webgpu_mode);

  if (const auto* noise = root.FindDict("noise")) {
    config_.canvas_noise = noise->FindBool("canvas").value_or(true);
    if (const auto* cm = noise->FindString("canvasMode")) {
      config_.canvas_mode = *cm;
    } else {
      config_.canvas_mode = config_.canvas_noise ? "edge-aware" : "safe";
    }
    config_.audio_noise = noise->FindBool("audio").value_or(true);
    config_.client_rects_noise = noise->FindBool("clientRects").value_or(true);
  }

  if (const auto* fonts = root.FindDict("fonts")) {
    config_.font_protection = fonts->FindBool("enabled").value_or(true);
    config_.font_whitelist_lower.clear();
    if (const auto* list = fonts->FindList("whitelist")) {
      for (const auto& item : *list) {
        if (item.is_string()) {
          config_.font_whitelist_lower.insert(ToLowerAscii(item.GetString()));
        }
      }
    }
  }

  if (const auto* webrtc = root.FindDict("webrtc")) {
    if (const auto* v = webrtc->FindString("mode")) config_.webrtc.mode = *v;
    if (const auto* v = webrtc->FindString("publicIp")) config_.webrtc.public_ip = *v;
    if (const auto* v = webrtc->FindString("localIp")) config_.webrtc.local_ip = *v;
  }

  if (const auto* psp = root.FindDict("portScanProtection")) {
    config_.port_scan_protection = psp->FindBool("enabled").value_or(true);
    config_.block_loopback = psp->FindBool("blockLoopback").value_or(true);
    config_.block_private_ranges = psp->FindBool("blockPrivateRanges").value_or(true);
    if (const auto* wl = psp->FindString("whitelistPorts")) {
      ParsePortWhitelist(*wl, config_.port_scan_whitelist);
    }
  }

  if (const auto* geo = root.FindDict("geolocation")) {
    if (const auto* m = geo->FindString("mode")) config_.geolocation.mode = *m;
    auto lat = geo->FindDouble("latitude");
    auto lon = geo->FindDouble("longitude");
    if (config_.geolocation.mode != "block" && lat.has_value() && lon.has_value()) {
      config_.geolocation.has_coords = true;
      config_.geolocation.latitude = *lat;
      config_.geolocation.longitude = *lon;
      config_.geolocation.accuracy = geo->FindDouble("accuracy").value_or(35.0);
    }
  }

  if (const auto* md = root.FindDict("mediaDevices")) {
    if (const auto* m = md->FindString("mode")) config_.media_devices.mode = *m;
    config_.media_devices.seed =
        static_cast<uint32_t>(md->FindInt("seed").value_or(config_.seed));
    config_.media_devices.audio_inputs =
        static_cast<uint32_t>(md->FindInt("audioInputCount").value_or(1));
    config_.media_devices.audio_outputs =
        static_cast<uint32_t>(md->FindInt("audioOutputCount").value_or(1));
    config_.media_devices.video_inputs =
        static_cast<uint32_t>(md->FindInt("videoInputCount").value_or(1));
  }

  if (const auto* svm = root.FindString("speechVoicesMode")) {
    config_.speech_voices_mode = *svm;
  }
  if (const auto* voices = root.FindList("speechVoices")) {
    config_.speech_voices.clear();
    for (const auto& item : *voices) {
      if (!item.is_dict()) continue;
      const auto& d = item.GetDict();
      SpeechVoiceSpec spec;
      if (const auto* v = d.FindString("name")) spec.name = *v;
      if (const auto* v = d.FindString("lang")) spec.lang = *v;
      spec.local_service = d.FindBool("localService").value_or(true);
      spec.is_default = d.FindBool("default").value_or(false);
      config_.speech_voices.push_back(std::move(spec));
    }
  }

  if (auto quota_kb = root.FindDouble("storageQuotaKb")) {
    if (*quota_kb > 1024.0) {
      config_.storage_quota_bytes = static_cast<uint64_t>(*quota_kb) * 1024ULL;
    }
  }

  config_.loaded = true;
  return true;
#else
  if (auto s = ExtractJsonNumber(raw, "seed")) config_.seed = static_cast<uint32_t>(*s);
  if (auto v = ExtractJsonString(raw, "environmentId")) config_.environment_id = *v;
  if (auto v = ExtractJsonString(raw, "brand")) config_.brand = *v;
  if (auto v = ExtractJsonString(raw, "os")) config_.os = *v;
  if (auto v = ExtractJsonString(raw, "platform")) config_.platform = *v;
  if (auto v = ExtractJsonString(raw, "language")) config_.language = *v;
  if (auto v = ExtractJsonString(raw, "timezone")) config_.timezone = *v;
  if (auto n = ExtractJsonNumber(raw, "hardwareConcurrency")) {
    config_.hardware_concurrency = static_cast<uint32_t>(*n);
  }
  if (auto n = ExtractJsonNumber(raw, "deviceMemory")) {
    config_.device_memory = ClampDeviceMemoryGb(static_cast<uint32_t>(*n));
  }
  if (auto v = ExtractJsonString(raw, "vendor")) config_.webgl.vendor = *v;
  if (auto v = ExtractJsonString(raw, "renderer")) config_.webgl.renderer = *v;
  config_.webgpu = DeriveWebGPUFromWebGL(config_.webgl, "match-webgl");
  if (auto v = ExtractJsonString(raw, "canvasMode")) config_.canvas_mode = *v;
  if (auto v = ExtractJsonString(raw, "webrtcMode")) config_.webrtc.mode = *v;
  if (auto v = ExtractJsonString(raw, "publicIp")) config_.webrtc.public_ip = *v;
  if (auto v = ExtractJsonString(raw, "localIp")) config_.webrtc.local_ip = *v;
  if (auto v = ExtractJsonString(raw, "whitelistPorts")) {
    ParsePortWhitelist(*v, config_.port_scan_whitelist);
  }
  if (auto b = ExtractJsonBool(raw, "blockLoopback")) config_.block_loopback = *b;
  if (auto b = ExtractJsonBool(raw, "blockPrivateRanges")) config_.block_private_ranges = *b;
  config_.media_devices.seed = config_.seed ^ 0x5A5A1234U;
  config_.loaded = true;
  return true;
#endif
}

size_t StealthConfig::ApplyEdgeAwareCanvasNoise(uint8_t* rgba,
                                                uint32_t width,
                                                uint32_t height,
                                                uint32_t row_stride_bytes,
                                                int32_t origin_x,
                                                int32_t origin_y,
                                                bool is_bgra,
                                                bool is_premul) const {
  if (!config_.loaded || !rgba || width < 3 || height < 3 ||
      row_stride_bytes < width * 4) {
    return 0;
  }
  if (config_.canvas_mode == "safe" || !config_.canvas_noise) {
    return 0;
  }

  // Snapshot original pixels so neighbor gradient checks are completely order-independent
  std::vector<uint8_t> orig(static_cast<size_t>(height) * width * 4);
  for (uint32_t y = 0; y < height; ++y) {
    const uint8_t* src = rgba + static_cast<size_t>(y) * row_stride_bytes;
    uint8_t* dst = orig.data() + static_cast<size_t>(y) * width * 4;
    std::copy(src, src + static_cast<size_t>(width) * 4, dst);
  }

  auto px_at = [&](uint32_t x, uint32_t y) -> const uint8_t* {
    return orig.data() + (static_cast<size_t>(y) * width + x) * 4;
  };
  auto pixel_eq = [&](const uint8_t* p1, const uint8_t* p2) -> bool {
    return p1[0] == p2[0] && p1[1] == p2[1] && p1[2] == p2[2] && p1[3] == p2[3];
  };

  size_t modified = 0;
  const uint64_t canvas_salt = 0x4A50434E5653ULL;  // "JPCNVS"
  for (uint32_t y = 1; y + 1 < height; ++y) {
    uint8_t* row = rgba + static_cast<size_t>(y) * row_stride_bytes;
    for (uint32_t x = 1; x + 1 < width; ++x) {
      const uint8_t* c = px_at(x, y);
      if (c[3] == 0) continue;  // Never perturb fully transparent background

      const uint8_t* l = px_at(x - 1, y);
      const uint8_t* r = px_at(x + 1, y);
      const uint8_t* u = px_at(x, y - 1);
      const uint8_t* d = px_at(x, y + 1);

      // Skip pixels inside uniform solid regions -> 0 altered pixels on solid fillRect()!
      if (pixel_eq(c, l) && pixel_eq(c, r) && pixel_eq(c, u) && pixel_eq(c, d)) {
        continue;
      }

      // Also skip crisp 2-color integer-aligned solid fillRect boundaries:
      // genuine anti-aliased text/curves have semi-transparent alpha (0 < A < 255) OR
      // at least 3 distinct pixel colors in the 5-pixel cross neighborhood.
      const bool semi_alpha = (c[3] > 0 && c[3] < 255);
      if (!semi_alpha) {
        int distinct = 1;
        const uint8_t* uniq[5] = {c, nullptr, nullptr, nullptr, nullptr};
        const uint8_t* nbrs[4] = {l, r, u, d};
        for (const uint8_t* nb : nbrs) {
          bool seen = false;
          for (int k = 0; k < distinct; ++k) {
            if (pixel_eq(nb, uniq[k])) {
              seen = true;
              break;
            }
          }
          if (!seen && distinct < 5) {
            uniq[distinct++] = nb;
          }
        }
        if (distinct < 3) {
          continue;
        }
      }

      uint8_t* px = row + static_cast<size_t>(x) * 4;
      const uint64_t gx = static_cast<uint64_t>(static_cast<int64_t>(origin_x) + x);
      const uint64_t gy = static_cast<uint64_t>(static_cast<int64_t>(origin_y) + y);
      uint64_t idx = (gy << 20) ^ gx;
      uint64_t h = SplitMix64((static_cast<uint64_t>(config_.seed) << 32) ^
                              canvas_salt ^ idx);
      // Perturb ~12.5% of anti-aliased pixels by deterministic +-1 on 1 RGB channel
      if ((h & 0x7ULL) != 0) continue;
      uint32_t logical_ch = static_cast<uint32_t>((h >> 3) % 3);  // 0=R, 1=G, 2=B
      uint32_t buf_ch = is_bgra ? (2U - logical_ch) : logical_ch;
      int delta = ((h >> 6) & 1ULL) ? 1 : -1;
      int max_allowed = is_premul ? static_cast<int>(px[3]) : 255;
      int next_val = static_cast<int>(px[buf_ch]) + delta;
      if (next_val >= 0 && next_val <= max_allowed) {
        px[buf_ch] = static_cast<uint8_t>(next_val);
        ++modified;
      }
    }
  }
  return modified;
}

bool StealthConfig::IsFontAllowed(const std::string& family_name) const {
  if (!config_.loaded || !config_.font_protection ||
      config_.font_whitelist_lower.empty()) {
    return true;
  }
  return config_.font_whitelist_lower.count(ToLowerAscii(family_name)) > 0;
}

std::optional<std::string> StealthConfig::RewriteWebRTCIp(
    const std::string& original_ip,
    bool is_host_candidate) const {
  if (!config_.loaded) {
    return std::nullopt;
  }
  if (config_.webrtc.mode == "disable") {
    return std::string();
  }
  if (config_.webrtc.mode != "replace") {
    return std::nullopt;
  }
  // Never rewrite mDNS `.local` hostnames (keeps RTCIceCandidate.address consistent with .candidate!)
  if (!original_ip.empty() && !LooksLikeIpv4OrIpv6Literal(original_ip)) {
    return std::nullopt;
  }
  if (is_host_candidate) {
    if (!config_.webrtc.local_ip.empty()) {
      return config_.webrtc.local_ip;
    }
    return std::nullopt;
  }
  if (!config_.webrtc.public_ip.empty()) {
    return config_.webrtc.public_ip;
  }
  return std::nullopt;
}

std::optional<std::string> StealthConfig::RewriteWebRTCCandidateLine(
    const std::string& candidate_line) const {
  if (!config_.loaded || candidate_line.empty()) {
    return std::nullopt;
  }
  if (config_.webrtc.mode == "disable") {
    return std::string();
  }
  if (config_.webrtc.mode != "replace") {
    return std::nullopt;
  }

  // ICE candidate format:
  // [a=]candidate:<foundation> <component> <protocol> <priority> <ip> <port> typ <type> [raddr <ip> rport <port>] ...
  std::vector<std::string> tokens = SplitWhitespaceTokens(candidate_line);
  if (tokens.size() < 8) {
    return std::nullopt;
  }
  const bool starts_cand =
      tokens[0].rfind("candidate:", 0) == 0 ||
      tokens[0].rfind("a=candidate:", 0) == 0;
  if (!starts_cand) {
    return std::nullopt;
  }

  std::string cand_type;
  for (size_t i = 6; i + 1 < tokens.size(); ++i) {
    if (tokens[i] == "typ") {
      cand_type = ToLowerAscii(tokens[i + 1]);
      break;
    }
  }
  bool is_host = (cand_type == "host");
  bool changed = false;

  // Token 4 is the primary connection IP (skip mDNS .local hostnames which already hide LAN IP)
  if (LooksLikeIpv4OrIpv6Literal(tokens[4])) {
    if (auto rep = RewriteWebRTCIp(tokens[4], is_host)) {
      if (!rep->empty() && *rep != tokens[4]) {
        tokens[4] = *rep;
        changed = true;
      }
    }
  }

  // Rewrite `raddr <ip>` (related address on srflx/prflx/relay candidates) to virtual LAN IP
  for (size_t i = 6; i + 1 < tokens.size(); ++i) {
    if (tokens[i] == "raddr" && LooksLikeIpv4OrIpv6Literal(tokens[i + 1]) &&
        tokens[i + 1] != "0.0.0.0") {
      const std::string& replacement =
          config_.webrtc.local_ip.empty() ? std::string("0.0.0.0") : config_.webrtc.local_ip;
      if (tokens[i + 1] != replacement) {
        tokens[i + 1] = replacement;
        changed = true;
      }
    }
  }

  if (!changed) {
    return std::nullopt;
  }
  return JoinWithSpace(tokens);
}

std::optional<std::string> StealthConfig::RewriteWebRTCSdp(
    const std::string& sdp) const {
  if (!config_.loaded || sdp.empty()) {
    return std::nullopt;
  }
  if (config_.webrtc.mode != "replace" && config_.webrtc.mode != "disable") {
    return std::nullopt;
  }

  std::string out;
  out.reserve(sdp.size() + 64);
  bool any_changed = false;
  size_t pos = 0;

  while (pos < sdp.size()) {
    size_t eol = sdp.find('\n', pos);
    std::string raw_line;
    std::string line_ending;
    if (eol == std::string::npos) {
      raw_line = sdp.substr(pos);
      pos = sdp.size();
    } else {
      raw_line = sdp.substr(pos, eol - pos);
      line_ending = "\n";
      if (!raw_line.empty() && raw_line.back() == '\r') {
        raw_line.pop_back();
        line_ending = "\r\n";
      }
      pos = eol + 1;
    }

    if (raw_line.rfind("a=candidate:", 0) == 0) {
      if (auto rewritten = RewriteWebRTCCandidateLine(raw_line)) {
        any_changed = true;
        if (rewritten->empty()) {
          // Drop candidate line completely in disable mode
          continue;
        }
        out += *rewritten;
        out += line_ending;
        continue;
      }
    } else if ((raw_line.rfind("c=IN IP4 ", 0) == 0 || raw_line.rfind("c=IN IP6 ", 0) == 0) &&
               config_.webrtc.mode == "replace") {
      std::string ip = raw_line.substr(9);
      if (ip != "0.0.0.0" && ip != "::" && LooksLikeIpv4OrIpv6Literal(ip)) {
        const std::string& target_ip = !config_.webrtc.public_ip.empty()
                                           ? config_.webrtc.public_ip
                                           : config_.webrtc.local_ip;
        if (!target_ip.empty() && ip != target_ip) {
          out += "c=IN IP4 ";
          out += target_ip;
          out += line_ending;
          any_changed = true;
          continue;
        }
      }
    } else if (raw_line.rfind("o=", 0) == 0 && config_.webrtc.mode == "replace") {
      auto toks = SplitWhitespaceTokens(raw_line);
      // o=<username> <sess-id> <sess-version> IN IP4 <addr>
      if (toks.size() >= 6 && toks[3] == "IN" && (toks[4] == "IP4" || toks[4] == "IP6") &&
          toks[5] != "127.0.0.1" && toks[5] != "0.0.0.0" && LooksLikeIpv4OrIpv6Literal(toks[5])) {
        const std::string& target_ip = !config_.webrtc.local_ip.empty()
                                           ? config_.webrtc.local_ip
                                           : std::string("127.0.0.1");
        if (toks[5] != target_ip) {
          toks[4] = "IP4";
          toks[5] = target_ip;
          out += JoinWithSpace(toks);
          out += line_ending;
          any_changed = true;
          continue;
        }
      }
    } else if (raw_line.rfind("a=rtcp:", 0) == 0 && config_.webrtc.mode == "replace") {
      auto toks = SplitWhitespaceTokens(raw_line);
      // a=rtcp:<port> IN IP4 <addr>
      if (toks.size() >= 4 && toks[1] == "IN" && (toks[2] == "IP4" || toks[2] == "IP6") &&
          toks[3] != "0.0.0.0" && LooksLikeIpv4OrIpv6Literal(toks[3])) {
        const std::string& target_ip = !config_.webrtc.public_ip.empty()
                                           ? config_.webrtc.public_ip
                                           : config_.webrtc.local_ip;
        if (!target_ip.empty() && toks[3] != target_ip) {
          toks[2] = "IP4";
          toks[3] = target_ip;
          out += JoinWithSpace(toks);
          out += line_ending;
          any_changed = true;
          continue;
        }
      }
    }

    out += raw_line;
    out += line_ending;
  }

  if (!any_changed) {
    return std::nullopt;
  }
  return out;
}

bool StealthConfig::ShouldBlockPortScan(const std::string& initiator_host,
                                        const std::string& target_host,
                                        uint16_t target_port) const {
  if (!config_.loaded || !config_.port_scan_protection) {
    return false;
  }
  if (target_port != 0 && config_.port_scan_whitelist.count(target_port) > 0) {
    return false;
  }
  const std::string init_l = StripBracketsAndLower(initiator_host);
  const std::string tgt_l = StripBracketsAndLower(target_host);
  if (init_l.empty() || IsLoopbackHost(init_l)) {
    return false;
  }
  if (config_.block_loopback && IsLoopbackHost(tgt_l)) {
    return true;
  }
  if (config_.block_private_ranges && IsPrivateNetworkHost(tgt_l)) {
    return true;
  }
  return false;
}

void StealthConfig::ApplyAudioBufferNoise(float* samples,
                                          size_t sample_count,
                                          uint32_t channel_index) const {
  if (!config_.loaded || !config_.audio_noise || !samples || sample_count == 0) {
    return;
  }
  const uint64_t audio_salt = 0x4A50415544494FULL ^ channel_index;
  // Non-periodic hash-selected indices + strictly skip digital silence (|s| < 1e-7)
  // so modulo-N autocorrelation and silence detectors cannot flag synthetic noise.
  for (size_t i = 0; i < sample_count; ++i) {
    if (std::fabs(samples[i]) < 1e-7f) continue;
    uint64_t sel = SplitMix64((static_cast<uint64_t>(config_.seed) << 32) ^ audio_salt ^ i);
    if ((sel & 0x7ULL) != 0) continue;
    double eps = DeterministicNoise(audio_salt ^ 0x9E3779B9ULL, static_cast<uint64_t>(i), 1.2e-6);
    samples[i] = static_cast<float>(static_cast<double>(samples[i]) + eps);
  }
}

double StealthConfig::DeterministicNoise(uint64_t domain_salt,
                                         uint64_t element_index,
                                         double amplitude) const {
  uint64_t mixed = SplitMix64(
      (static_cast<uint64_t>(config_.seed) << 32) ^ domain_salt ^ element_index);
  double unit = (static_cast<double>(mixed >> 11) * (1.0 / 4503599627370496.0)) - 1.0;
  return unit * amplitude;
}

std::string StealthConfig::DeterministicMediaDeviceId(const std::string& kind,
                                                      uint32_t index) const {
  uint64_t salt = 0x4A504D44ULL;
  for (unsigned char c : kind) {
    salt = salt * 131 + c;
  }
  uint64_t h1 = SplitMix64(static_cast<uint64_t>(config_.media_devices.seed) ^ salt ^ index);
  uint64_t h2 = SplitMix64(h1 ^ 0xA5A5A5A5A5A5A5A5ULL);
  uint64_t h3 = SplitMix64(h2 ^ 0x5A5A5A5A5A5A5A5AULL);
  uint64_t h4 = SplitMix64(h3 ^ 0xDEADBEEFCAFEBABEULL);
  char buf[65];
  std::snprintf(buf, sizeof(buf), "%016llx%016llx%016llx%016llx",
                static_cast<unsigned long long>(h1),
                static_cast<unsigned long long>(h2),
                static_cast<unsigned long long>(h3),
                static_cast<unsigned long long>(h4));
  return std::string(buf);
}

}  // namespace jiepower

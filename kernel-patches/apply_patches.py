#!/usr/bin/env python3
"""
JiePower-Chromium Automated C++ Source Patcher (Verified against Chromium 148.0.7778.215)

Idempotently injects `//third_party/jiepower:jiepower_stealth` and wires all 4
anti-detect C++ pillars into a checked-out Chromium 148 source tree:
  - Pillar 1: Zero-argv profile config loader (`jiepower_fp.json` -> Browser / Renderer / Network Utility)
  - Pillar 2: Edge-Aware Canvas (0 solid-fill distortion on getImageData/toDataURL/toBlob),
              WebGL + WebGPU persona alignment, DirectWrite font whitelist, AudioBuffer noise,
              and W3C-capped hardwareConcurrency / deviceMemory (<= 8 GB)
  - Pillar 3: Native WebRTC Replace mode (address + relatedAddress + ICE candidate + full SDP rewrite)
  - Pillar 4: Native Network-layer Port-Scan Protection (WebSocket + HTTP/fetch/XHR cross-origin block)

Usage:
  python3 kernel-patches/apply_patches.py --src C:/jiepower-chromium-build/src --strict
  python3 kernel-patches/apply_patches.py --src C:/jiepower-chromium-build/src --check --strict
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

MARKER = "JIEPOWER_STEALTH_PATCH"
SCRIPT_DIR = Path(__file__).resolve().parent


def inject_third_party_module(src_dir: Path, check_only: bool) -> list[str]:
    actions: list[str] = []
    target_dir = src_dir / "third_party" / "jiepower"
    build_gn = """# Copyright 2026 JiePower Browser Authors.
source_set("jiepower_stealth") {
  sources = [
    "jiepower_config.cc",
    "jiepower_config.h",
  ]
  deps = [
    "//base",
  ]
  defines = [ "CHROMIUM_BUILD" ]
  configs -= [ "//build/config/compiler:chromium_code" ]
  configs += [ "//build/config/compiler:no_chromium_code" ]
}
"""
    if check_only:
        actions.append(f"[CHECK] Would populate {target_dir} with jiepower_config.h/.cc + BUILD.gn")
        return actions

    target_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(SCRIPT_DIR / "include" / "jiepower_config.h", target_dir / "jiepower_config.h")
    shutil.copy2(SCRIPT_DIR / "src" / "jiepower_config.cc", target_dir / "jiepower_config.cc")
    (target_dir / "BUILD.gn").write_text(build_gn, encoding="utf-8")
    actions.append("[OK] Installed //third_party/jiepower:jiepower_stealth")
    return actions


def insert_includes(text: str, includes: list[str]) -> str:
    updated = text
    for inc in reversed(includes):
        if inc in updated:
            continue
        inc_match = re.search(r'^(#include\s+[<"][^>"]+[>"])', updated, flags=re.MULTILINE)
        if inc_match:
            pos = inc_match.start()
            updated = updated[:pos] + inc + "\n" + updated[pos:]
        else:
            updated = inc + "\n" + updated
    return updated


def patch_file_regex(
    src_dir: Path,
    rel_path: str,
    tag: str,
    includes: list[str],
    anchor_pattern: str,
    insertion: str,
    mode: str = "after",
    check_only: bool = False,
) -> str:
    full_path = src_dir / rel_path
    if not full_path.is_file():
        return f"[WARN] File not found: {rel_path}"

    text = full_path.read_text(encoding="utf-8", errors="replace")
    guard = f"// {MARKER}:{tag}"
    if guard in text:
        return f"[SKIP] Already patched ({tag}): {rel_path}"

    m = re.search(anchor_pattern, text, flags=re.MULTILINE | re.DOTALL)
    if not m:
        return f"[WARN] Anchor not matched for {tag} in {rel_path}"

    updated = insert_includes(text, includes)
    m = re.search(anchor_pattern, updated, flags=re.MULTILINE | re.DOTALL)
    if not m:
        return f"[WARN] Anchor lost after include insert for {tag} in {rel_path}"

    block = f"\n  {guard}\n{insertion}\n  // END {MARKER}:{tag}\n"
    if mode == "before":
        updated = updated[: m.start()] + block + updated[m.start() :]
    elif mode == "replace":
        updated = updated[: m.start()] + block.strip("\n") + updated[m.end() :]
    else:
        updated = updated[: m.end()] + block + updated[m.end() :]

    if check_only:
        return f"[CHECK] Anchor matched for {tag}: {rel_path}"

    full_path.write_text(updated, encoding="utf-8")
    return f"[OK] Patched ({tag}): {rel_path}"


def add_gn_dep_to_target(
    src_dir: Path,
    rel_gn_path: str,
    target_anchor: str,
    dep: str,
    check_only: bool,
) -> str:
    """Inject `dep` inside the `deps = [` (or `deps += [`) block of a specific GN target."""
    full_path = src_dir / rel_gn_path
    if not full_path.is_file():
        return f"[WARN] GN file missing: {rel_gn_path}"

    text = full_path.read_text(encoding="utf-8", errors="replace")
    tm = re.search(target_anchor, text, flags=re.MULTILINE)
    if not tm:
        return f"[WARN] GN target `{target_anchor}` not found in {rel_gn_path}"

    # Search forward from the target header for its deps list
    tail = text[tm.end() :]
    dm = re.search(r"(\bdeps\s*\+?=\s*\[)", tail)
    if not dm:
        return f"[WARN] Could not find deps = [ inside target in {rel_gn_path}"

    # Check whether dep is already inside this deps = [ ... ] block (works even for 100KB+ sources lists)
    close_bracket = tail.find("]", dm.end())
    deps_slice = tail[dm.end() : close_bracket] if close_bracket != -1 else tail[dm.end() : dm.end() + 8000]
    if dep in deps_slice:
        return f"[SKIP] GN dep already present in {rel_gn_path} ({target_anchor})"

    insert_at = tm.end() + dm.end()
    updated = text[:insert_at] + f'\n    "{dep}",' + text[insert_at:]
    if check_only:
        return f"[CHECK] Would wire {dep} into {rel_gn_path} ({target_anchor})"
    full_path.write_text(updated, encoding="utf-8")
    return f"[OK] Wired GN dep {dep} into {rel_gn_path}"


def add_deps_rule(src_dir: Path, rel_deps_path: str, rule: str, check_only: bool) -> str:
    full_path = src_dir / rel_deps_path
    if not full_path.is_file():
        return f"[SKIP] DEPS file optional/absent: {rel_deps_path}"
    text = full_path.read_text(encoding="utf-8", errors="replace")
    if rule in text:
        return f"[SKIP] DEPS rule already present: {rel_deps_path}"
    m = re.search(r"(include_rules\s*=\s*\[)", text)
    if not m:
        return f"[SKIP] No include_rules in {rel_deps_path}"
    updated = text[: m.end()] + f'\n  "{rule}",' + text[m.end() :]
    if check_only:
        return f"[CHECK] Would add {rule} to {rel_deps_path}"
    full_path.write_text(updated, encoding="utf-8")
    return f"[OK] Added {rule} to {rel_deps_path}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Apply JiePower-Chromium 148 C++ stealth patches")
    parser.add_argument("--src", required=True, help="Path to Chromium src/ directory")
    parser.add_argument("--check", action="store_true", help="Dry-run anchor verification only")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any patch or GN anchor warns")
    args = parser.parse_args()

    src_dir = Path(args.src).resolve()
    if not src_dir.is_dir():
        print(f"[ERR] Chromium src directory not found: {src_dir}", file=sys.stderr)
        return 1

    logs: list[str] = []
    logs.extend(inject_third_party_module(src_dir, args.check))

    jp_dep = "//third_party/jiepower:jiepower_stealth"
    jp_inc = '#include "third_party/jiepower/jiepower_config.h"'

    # 1. Wire exact GN targets (verified against Chromium 148.0.7778.215)
    gn_targets = [
        ("chrome/BUILD.gn", r'shared_library\("chrome_dll"\)\s*\{'),
        ("content/renderer/BUILD.gn", r'target\(link_target_type,\s*"renderer"\)\s*\{'),
        ("content/utility/BUILD.gn", r'source_set\("utility"\)\s*\{'),
        ("third_party/blink/renderer/modules/webgl/BUILD.gn", r'blink_modules_sources\("webgl"\)\s*\{'),
        ("third_party/blink/renderer/modules/webgpu/BUILD.gn", r'blink_modules_sources\("webgpu"\)\s*\{'),
        ("third_party/blink/renderer/modules/canvas/BUILD.gn", r'blink_modules_sources\("canvas"\)\s*\{'),
        ("third_party/blink/renderer/modules/peerconnection/BUILD.gn", r'blink_modules_sources\("peerconnection"\)\s*\{'),
        ("third_party/blink/renderer/modules/webaudio/BUILD.gn", r'blink_modules_sources\("webaudio"\)\s*\{'),
        ("third_party/blink/renderer/core/BUILD.gn", r'component\("core"\)\s*\{'),
        ("third_party/blink/renderer/platform/BUILD.gn", r'component\("platform"\)\s*\{'),
        ("services/network/BUILD.gn", r'component\("network_service"\)\s*\{'),
    ]
    for gn_file, target_re in gn_targets:
        logs.append(add_gn_dep_to_target(src_dir, gn_file, target_re, jp_dep, args.check))

    # Allow `#include "third_party/jiepower/..."` in checkdeps / gn check
    for deps_file in [
        "third_party/blink/renderer/core/DEPS",
        "third_party/blink/renderer/modules/DEPS",
        "third_party/blink/renderer/platform/DEPS",
        "services/network/DEPS",
    ]:
        logs.append(add_deps_rule(src_dir, deps_file, "+third_party/jiepower", args.check))

    # =========================================================================
    # PILLAR 1: Zero-argv profile config loader (Browser + Renderer + Utility/Network)
    # =========================================================================
    logs.append(
        patch_file_regex(
            src_dir,
            "chrome/app/chrome_main_delegate.cc",
            "001A_BROWSER_INIT",
            ["#include <cstdlib>", jp_inc],
            r"std::optional<int>\s+ChromeMainDelegate::BasicStartupComplete\(\)\s*\{",
            """  {
    const base::CommandLine* jp_cmd = base::CommandLine::ForCurrentProcess();
    if (jp_cmd && jp_cmd->HasSwitch(switches::kUserDataDir)) {
      std::string jp_dir = jp_cmd->GetSwitchValuePath(switches::kUserDataDir).AsUTF8Unsafe();
      if (jiepower::StealthConfig::GetInstance().LoadFromUserDataDir(jp_dir)) {
        const std::string& jp_payload = jiepower::StealthConfig::GetInstance().raw_json();
        if (!jp_payload.empty()) {
#if BUILDFLAG(IS_WIN)
          _putenv_s("JIEPOWER_FP_INTERNAL_JSON", jp_payload.c_str());
#else
          setenv("JIEPOWER_FP_INTERNAL_JSON", jp_payload.c_str(), 1);
#endif
        }
      }
    }
  }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "content/renderer/renderer_main.cc",
            "001B_RENDERER_INIT",
            ["#include <cstdlib>", jp_inc],
            r"int\s+RendererMain\(MainFunctionParams\s+parameters\)\s*\{",
            """  if (const char* jp_env = std::getenv("JIEPOWER_FP_INTERNAL_JSON")) {
    jiepower::StealthConfig::GetInstance().LoadFromJsonString(jp_env);
  }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "content/utility/utility_main.cc",
            "001C_UTILITY_NETWORK_INIT",
            ["#include <cstdlib>", jp_inc],
            r"int\s+UtilityMain\(MainFunctionParams\s+parameters\)\s*\{",
            """  if (const char* jp_env = std::getenv("JIEPOWER_FP_INTERNAL_JSON")) {
    jiepower::StealthConfig::GetInstance().LoadFromJsonString(jp_env);
  }""",
            mode="after",
            check_only=args.check,
        )
    )

    # =========================================================================
    # PILLAR 2: Edge-Aware Canvas (0 Solid-Fill Alteration) + WebGL + WebGPU + Fonts + Audio + Hardware
    # =========================================================================
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc",
            "002A_CANVAS_GETIMAGEDATA",
            [jp_inc],
            r"if\s*\(!read_pixels_successful\)\s*\{\s*SkIRect\s+bounds\s*=\s*snapshot->PaintImageForCurrentFrame\(\)\.GetSkImageInfo\(\)\.bounds\(\);\s*DCHECK\(!bounds\.intersect\(SkIRect::MakeXYWH\(sx,\s*sy,\s*sw,\s*sh\)\)\);\s*\}",
            """    else if (jiepower::StealthConfig::GetInstance().IsLoaded() &&
             (image_data_pixmap.colorType() == kRGBA_8888_SkColorType ||
              image_data_pixmap.colorType() == kBGRA_8888_SkColorType)) {
      jiepower::StealthConfig::GetInstance().ApplyEdgeAwareCanvasNoise(
          static_cast<uint8_t*>(image_data_pixmap.writable_addr()),
          static_cast<uint32_t>(image_data_pixmap.width()),
          static_cast<uint32_t>(image_data_pixmap.height()),
          static_cast<uint32_t>(image_data_pixmap.rowBytes()),
          sx,
          sy,
          image_data_pixmap.colorType() == kBGRA_8888_SkColorType,
          image_data_pixmap.alphaType() == kPremul_SkAlphaType);
    }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/platform/graphics/image_data_buffer.cc",
            "002B_CANVAS_ENCODE_IMAGE",
            ["#include <cstring>", "#include <vector>", jp_inc],
            r"bool\s+ImageDataBuffer::EncodeImage\(const\s+ImageEncodingMimeType\s+mime_type,\s*const\s+double&\s+quality,\s*Vector<unsigned\s+char>\*\s+encoded_image\)\s+const\s*\{",
            """  if (jiepower::StealthConfig::GetInstance().IsLoaded() &&
      jiepower::StealthConfig::GetInstance().config().canvas_mode != "safe" &&
      (pixmap_.colorType() == kRGBA_8888_SkColorType ||
       pixmap_.colorType() == kBGRA_8888_SkColorType) &&
      pixmap_.addr() && pixmap_.computeByteSize() > 0) {
    std::vector<uint8_t> jp_pixels(pixmap_.computeByteSize());
    std::memcpy(jp_pixels.data(), pixmap_.addr(), jp_pixels.size());
    jiepower::StealthConfig::GetInstance().ApplyEdgeAwareCanvasNoise(
        jp_pixels.data(), static_cast<uint32_t>(pixmap_.width()),
        static_cast<uint32_t>(pixmap_.height()),
        static_cast<uint32_t>(pixmap_.rowBytes()),
        0, 0,
        pixmap_.colorType() == kBGRA_8888_SkColorType,
        pixmap_.alphaType() == kPremul_SkAlphaType);
    SkPixmap jp_pixmap(pixmap_.info(), jp_pixels.data(), pixmap_.rowBytes());
    return ImageEncoder::Encode(encoded_image, jp_pixmap, mime_type, quality);
  }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/platform/graphics/image_data_buffer.cc",
            "002C_CANVAS_TODATAURL",
            ["#include <cstring>", "#include <vector>", jp_inc],
            r"String\s+ImageDataBuffer::ToDataURL\(const\s+ImageEncodingMimeType\s+mime_type,\s*const\s+double&\s+quality\)\s+const\s*\{\s*DCHECK\(is_valid_\);\s*Vector<unsigned\s+char>\s+result;",
            """  if (jiepower::StealthConfig::GetInstance().IsLoaded() &&
      jiepower::StealthConfig::GetInstance().config().canvas_mode != "safe" &&
      (pixmap_.colorType() == kRGBA_8888_SkColorType ||
       pixmap_.colorType() == kBGRA_8888_SkColorType) &&
      pixmap_.addr() && pixmap_.computeByteSize() > 0) {
    std::vector<uint8_t> jp_pixels(pixmap_.computeByteSize());
    std::memcpy(jp_pixels.data(), pixmap_.addr(), jp_pixels.size());
    jiepower::StealthConfig::GetInstance().ApplyEdgeAwareCanvasNoise(
        jp_pixels.data(), static_cast<uint32_t>(pixmap_.width()),
        static_cast<uint32_t>(pixmap_.height()),
        static_cast<uint32_t>(pixmap_.rowBytes()),
        0, 0,
        pixmap_.colorType() == kBGRA_8888_SkColorType,
        pixmap_.alphaType() == kPremul_SkAlphaType);
    SkPixmap jp_pixmap(pixmap_.info(), jp_pixels.data(), pixmap_.rowBytes());
    if (!ImageEncoder::Encode(&result, jp_pixmap, mime_type, quality)) {
      return "data:,";
    }
    return StrCat({"data:", ImageEncoderUtils::MimeTypeName(mime_type),
                   ";base64,", Base64Encode(result)});
  }""",
            mode="after",
            check_only=args.check,
        )
    )

    # WebGL persona vendor/renderer (strictly inside ExtensionEnabled(kWebGLDebugRendererInfoName) per W3C spec!)
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
            "002D_WEBGL_RENDERER",
            [jp_inc],
            r"case\s+WebGLDebugRendererInfo::kUnmaskedRendererWebgl:\s*if\s*\(ExtensionEnabled\(kWebGLDebugRendererInfoName\)\)\s*\{",
            """        const auto& jp_cfg = jiepower::StealthConfig::GetInstance().config();
        if (jp_cfg.loaded && !jp_cfg.webgl.renderer.empty()) {
          return WebGLAny(script_state, String::FromUTF8(jp_cfg.webgl.renderer));
        }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
            "002D_WEBGL_VENDOR",
            [jp_inc],
            r"case\s+WebGLDebugRendererInfo::kUnmaskedVendorWebgl:\s*if\s*\(ExtensionEnabled\(kWebGLDebugRendererInfoName\)\)\s*\{",
            """        const auto& jp_cfg = jiepower::StealthConfig::GetInstance().config();
        if (jp_cfg.loaded && !jp_cfg.webgl.vendor.empty()) {
          return WebGLAny(script_state, String::FromUTF8(jp_cfg.webgl.vendor));
        }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
            "002D_WEBGL_LIMITS",
            [jp_inc],
            r"if\s*\(isContextLost\(\)\)\s*return\s+ScriptValue::CreateNull\(script_state->GetIsolate\(\)\);",
            """  const auto& jp_cfg = jiepower::StealthConfig::GetInstance().config();
  if (jp_cfg.loaded) {
    if (pname == GL_MAX_TEXTURE_SIZE) {
      return WebGLAny(script_state, static_cast<int>(jp_cfg.webgl.max_texture_size));
    }
    if (pname == GL_MAX_RENDERBUFFER_SIZE) {
      return WebGLAny(script_state, static_cast<int>(jp_cfg.webgl.max_renderbuffer_size));
    }
    if (pname == GL_MAX_VERTEX_ATTRIBS) {
      return WebGLAny(script_state, static_cast<int>(jp_cfg.webgl.max_vertex_attribs));
    }
    if (pname == GL_MAX_COMBINED_TEXTURE_IMAGE_UNITS) {
      return WebGLAny(script_state, static_cast<int>(jp_cfg.webgl.max_combined_texture_units));
    }
  }""",
            mode="after",
            check_only=args.check,
        )
    )

    # WebGPU GPUAdapterInfo full 4-field alignment with WebGL persona
    for field in ["vendor", "architecture", "device", "description"]:
        logs.append(
            patch_file_regex(
                src_dir,
                "third_party/blink/renderer/modules/webgpu/gpu_adapter_info.cc",
                f"002E_WEBGPU_{field.upper()}",
                [jp_inc],
                rf"const\s+String&\s+GPUAdapterInfo::{field}\(\)\s*const\s*\{{",
                f"""  const auto& jp_cfg = jiepower::StealthConfig::GetInstance().config();
  if (jp_cfg.loaded && jp_cfg.webgpu.mode == "match-webgl" && !jp_cfg.webgpu.{field}.empty()) {{
    static thread_local String jp_val;
    jp_val = String::FromUTF8(jp_cfg.webgpu.{field});
    return jp_val;
  }}""",
                mode="after",
                check_only=args.check,
            )
        )

    # DirectWrite Font Whitelist Isolation (exact Chromium 148 FontCache::CreateFontPlatformData)
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/platform/fonts/win/font_cache_skia_win.cc",
            "003_DIRECTWRITE_FONTS",
            [jp_inc],
            r"DCHECK_EQ\(creation_params\.CreationType\(\),\s*kCreateFontByFamily\);",
            """  if (jiepower::StealthConfig::GetInstance().IsLoaded()) {
    std::string jp_fam = creation_params.Family().Utf8();
    if (!jp_fam.empty() && !jiepower::StealthConfig::GetInstance().IsFontAllowed(jp_fam)) {
      return nullptr;
    }
  }""",
            mode="after",
            check_only=args.check,
        )
    )

    # AudioBuffer sub-audible deterministic noise (applied once at buffer creation)
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/modules/webaudio/audio_buffer.cc",
            "006A_AUDIOBUFFER",
            [jp_inc],
            r"channel_data_array->AsSpan\(\)\.copy_from\(bus->Channel\(i\)->Span\(\)\);",
            """    if (jiepower::StealthConfig::GetInstance().IsLoaded()) {
      auto jp_span = channel_data_array->AsSpan();
      jiepower::StealthConfig::GetInstance().ApplyAudioBufferNoise(
          jp_span.data(), jp_span.size(), i);
    }""",
            mode="after",
            check_only=args.check,
        )
    )

    # Hardware Concurrency & W3C Device Memory Cap (<= 8 GB)
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/core/frame/navigator_concurrent_hardware.cc",
            "006B_CORES",
            [jp_inc],
            r"unsigned\s+NavigatorConcurrentHardware::hardwareConcurrency\(\)\s*const\s*\{",
            """  const auto& jp_cfg = jiepower::StealthConfig::GetInstance().config();
  if (jp_cfg.loaded && jp_cfg.hardware_concurrency > 0) {
    return jp_cfg.hardware_concurrency;
  }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/core/frame/navigator_device_memory.cc",
            "006C_MEMORY",
            [jp_inc],
            r"float\s+NavigatorDeviceMemory::deviceMemory\(\)\s*const\s*\{",
            """  const auto& jp_cfg = jiepower::StealthConfig::GetInstance().config();
  if (jp_cfg.loaded && jp_cfg.device_memory > 0) {
    return static_cast<float>(jp_cfg.device_memory);
  }""",
            mode="after",
            check_only=args.check,
        )
    )

    # =========================================================================
    # PILLAR 3: Native WebRTC Replace (ICE candidate + address + relatedAddress + SDP)
    # =========================================================================
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/modules/peerconnection/rtc_ice_candidate.cc",
            "004A_WEBRTC_CANDIDATE",
            [jp_inc],
            r"String\s+RTCIceCandidate::candidate\(\)\s*const\s*\{",
            """  if (jiepower::StealthConfig::GetInstance().IsLoaded()) {
    std::string jp_raw = platform_candidate_->Candidate().Utf8();
    if (auto jp_rewritten =
            jiepower::StealthConfig::GetInstance().RewriteWebRTCCandidateLine(jp_raw)) {
      return String::FromUTF8(*jp_rewritten);
    }
  }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/modules/peerconnection/rtc_ice_candidate.cc",
            "004B_WEBRTC_ADDRESS",
            [jp_inc],
            r"String\s+RTCIceCandidate::address\(\)\s*const\s*\{",
            """  if (jiepower::StealthConfig::GetInstance().IsLoaded()) {
    std::string jp_orig = platform_candidate_->Address().Utf8();
    bool jp_is_host = (platform_candidate_->Type() == "host");
    if (auto jp_rewritten =
            jiepower::StealthConfig::GetInstance().RewriteWebRTCIp(jp_orig, jp_is_host)) {
      return String::FromUTF8(*jp_rewritten);
    }
  }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/modules/peerconnection/rtc_ice_candidate.cc",
            "004C_WEBRTC_RADDR",
            [jp_inc],
            r"String\s+RTCIceCandidate::relatedAddress\(\)\s*const\s*\{",
            """  if (jiepower::StealthConfig::GetInstance().IsLoaded()) {
    String jp_rel = platform_candidate_->RelatedAddress();
    if (!jp_rel.IsNull() && !jp_rel.empty()) {
      if (auto jp_rewritten =
              jiepower::StealthConfig::GetInstance().RewriteWebRTCIp(jp_rel.Utf8(), true)) {
        return String::FromUTF8(*jp_rewritten);
      }
    }
  }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "third_party/blink/renderer/modules/peerconnection/rtc_session_description.cc",
            "004D_WEBRTC_SDP",
            [jp_inc],
            r"String\s+RTCSessionDescription::sdp\(\)\s*const\s*\{",
            """  if (jiepower::StealthConfig::GetInstance().IsLoaded()) {
    std::string jp_sdp = platform_session_description_->Sdp().Utf8();
    if (auto jp_rewritten =
            jiepower::StealthConfig::GetInstance().RewriteWebRTCSdp(jp_sdp)) {
      return String::FromUTF8(*jp_rewritten);
    }
  }""",
            mode="after",
            check_only=args.check,
        )
    )

    # =========================================================================
    # PILLAR 4: Native Network-layer Port-Scan Protection (WebSocket + HTTP/fetch/XHR)
    # =========================================================================
    logs.append(
        patch_file_regex(
            src_dir,
            "services/network/websocket.cc",
            "005A_WS_PORTSCAN",
            [jp_inc],
            r"void\s+WebSocket::AddChannel\([^)]*\)\s*\{",
            """  if (jiepower::StealthConfig::GetInstance().IsLoaded()) {
    std::string jp_init = origin_.host();
    std::string jp_tgt = socket_url.host();
    int jp_raw_port = socket_url.EffectiveIntPort();
    uint16_t jp_port = (jp_raw_port > 0 && jp_raw_port <= 65535) ? static_cast<uint16_t>(jp_raw_port) : 0;
    if (origin_.scheme() != "chrome-extension" &&
        jiepower::StealthConfig::GetInstance().ShouldBlockPortScan(jp_init, jp_tgt, jp_port)) {
      OnConnectionError(FROM_HERE);
      return;
    }
  }""",
            mode="after",
            check_only=args.check,
        )
    )
    logs.append(
        patch_file_regex(
            src_dir,
            "services/network/cors/cors_url_loader_factory.cc",
            "005B_HTTP_PORTSCAN",
            [jp_inc],
            r"if\s*\(!IsValidRequest\(resource_request,\s*options,\s*traffic_annotation\)\)\s*\{\s*mojo::Remote<mojom::URLLoaderClient>\(std::move\(client\)\)\s*->OnComplete\(URLLoaderCompletionStatus\(net::ERR_INVALID_ARGUMENT\)\);\s*return;\s*\}",
            """  if (jiepower::StealthConfig::GetInstance().IsLoaded() &&
      resource_request.request_initiator.has_value() &&
      resource_request.request_initiator->scheme() != "chrome-extension") {
    std::string jp_init = resource_request.request_initiator->host();
    std::string jp_tgt = resource_request.url.host();
    int jp_raw_port = resource_request.url.EffectiveIntPort();
    uint16_t jp_port = (jp_raw_port > 0 && jp_raw_port <= 65535) ? static_cast<uint16_t>(jp_raw_port) : 0;
    if (jiepower::StealthConfig::GetInstance().ShouldBlockPortScan(jp_init, jp_tgt, jp_port)) {
      mojo::Remote<mojom::URLLoaderClient>(std::move(client))
          ->OnComplete(URLLoaderCompletionStatus(net::ERR_ADDRESS_UNREACHABLE));
      return;
    }
  }""",
            mode="after",
            check_only=args.check,
        )
    )

    warns = [line for line in logs if line.startswith("[WARN]")]
    for line in logs:
        print(line)

    print(f"\nSummary: {len(logs)} steps processed, {len(warns)} warnings.")
    if args.strict and warns:
        print("[ERR] Strict mode failed due to unmatched anchors or missing targets.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

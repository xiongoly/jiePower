#!/usr/bin/env python3
"""
Fast Chromium Release Tag Anchor Verifier for CI & Local Pre-Flight Checks.

Downloads ONLY the ~28 target C++ / BUILD.gn / DEPS files for a given Chromium release tag
from chromium.googlesource.com (~1 MB total, ~5 seconds), then runs `apply_patches.py --strict`
twice (apply + idempotency check) to prove 100% of C++ hooks match upstream Chromium
before starting a multi-hour cloud build!

Usage:
  python3 kernel-patches/verify_chromium_anchors.py --tag 148.0.7778.215
"""

from __future__ import annotations

import argparse
import base64
import os
import subprocess
import sys
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent

TARGET_FILES = [
    "chrome/BUILD.gn",
    "chrome/app/chrome_main_delegate.cc",
    "content/renderer/BUILD.gn",
    "content/renderer/renderer_main.cc",
    "content/utility/BUILD.gn",
    "content/utility/utility_main.cc",
    "third_party/blink/renderer/modules/webgl/BUILD.gn",
    "third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc",
    "third_party/blink/renderer/modules/webgpu/BUILD.gn",
    "third_party/blink/renderer/modules/webgpu/gpu_adapter_info.cc",
    "third_party/blink/renderer/modules/canvas/BUILD.gn",
    "third_party/blink/renderer/modules/canvas/canvas2d/base_rendering_context_2d.cc",
    "third_party/blink/renderer/platform/BUILD.gn",
    "third_party/blink/renderer/platform/DEPS",
    "third_party/blink/renderer/platform/graphics/image_data_buffer.cc",
    "third_party/blink/renderer/platform/fonts/win/font_cache_skia_win.cc",
    "third_party/blink/renderer/modules/peerconnection/BUILD.gn",
    "third_party/blink/renderer/modules/peerconnection/rtc_ice_candidate.cc",
    "third_party/blink/renderer/modules/peerconnection/rtc_session_description.cc",
    "third_party/blink/renderer/modules/webaudio/BUILD.gn",
    "third_party/blink/renderer/modules/webaudio/audio_buffer.cc",
    "third_party/blink/renderer/core/BUILD.gn",
    "third_party/blink/renderer/core/DEPS",
    "third_party/blink/renderer/core/frame/navigator_concurrent_hardware.cc",
    "third_party/blink/renderer/core/frame/navigator_device_memory.cc",
    "third_party/blink/renderer/modules/DEPS",
    "services/network/BUILD.gn",
    "services/network/DEPS",
    "services/network/websocket.cc",
    "services/network/cors/cors_url_loader_factory.cc",
]


def build_opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    if proxy:
        return urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy, "http": proxy}))
    return urllib.request.build_opener()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify JiePower C++ patch anchors against upstream Chromium tag")
    parser.add_argument("--tag", default="148.0.7778.215", help="Chromium release tag")
    parser.add_argument("--cache-dir", default="", help="Optional existing directory containing fetched Chromium files")
    args = parser.parse_args()

    tmp_obj = None
    if args.cache_dir and Path(args.cache_dir).is_dir():
        work_src = Path(args.cache_dir).resolve()
        print(f"[INFO] Using cached Chromium {args.tag} tree: {work_src}")
    else:
        tmp_obj = tempfile.TemporaryDirectory(prefix=f"jiepower-verify-{args.tag}-")
        work_src = Path(tmp_obj.name)
        opener = build_opener()

        def fetch_one(rel: str) -> tuple[str, bool, str]:
            dest = work_src / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            urls = [
                (f"https://raw.githubusercontent.com/chromium/chromium/refs/tags/{args.tag}/{rel}", False),
                (f"https://chromium.googlesource.com/chromium/src/+/refs/tags/{args.tag}/{rel}?format=TEXT", True),
            ]
            last_err = ""
            for url, is_b64 in urls:
                for attempt in range(2):
                    try:
                        req = urllib.request.Request(url, headers={"User-Agent": "JiePower-AnchorVerifier/2.0"})
                        raw = opener.open(req, timeout=25).read()
                        data = base64.b64decode(raw) if is_b64 else raw
                        dest.write_bytes(data)
                        return (rel, True, f"{len(data)} bytes")
                    except Exception as e:
                        last_err = str(e)
                        if attempt == 0:
                            import time
                            time.sleep(0.8)
            return (rel, False, last_err)

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(fetch_one, TARGET_FILES))
        failures = [r for r in results if not r[1]]
        print(f"[INFO] Fetched {len(results) - len(failures)}/{len(results)} files from Chromium {args.tag}")
        for rel, _, err in failures:
            print(f"[ERR] Failed to fetch {rel}: {err}", file=sys.stderr)
        if failures:
            return 1

    patcher = str(SCRIPT_DIR / "apply_patches.py")
    print("\n=== Pass 1: Strict Dry-Run Anchor Verification ===")
    r1 = subprocess.run([sys.executable, patcher, "--src", str(work_src), "--check", "--strict"])
    if r1.returncode != 0:
        return r1.returncode

    print("\n=== Pass 2: Full Patch Application (--strict) ===")
    r2 = subprocess.run([sys.executable, patcher, "--src", str(work_src), "--strict"])
    if r2.returncode != 0:
        return r2.returncode

    print("\n=== Pass 3: Idempotency Re-Apply Verification (--strict) ===")
    r3 = subprocess.run(
        [sys.executable, patcher, "--src", str(work_src), "--strict"],
        capture_output=True,
        text=True,
    )
    print(r3.stdout, end="")
    if r3.stderr:
        print(r3.stderr, end="", file=sys.stderr)
    if r3.returncode != 0:
        return r3.returncode
    non_idempotent = [
        line for line in r3.stdout.splitlines()
        if line.startswith("[OK] Patched") or line.startswith("[OK] Wired") or line.startswith("[OK] Added")
    ]
    if non_idempotent:
        print(f"[ERR] Non-idempotent patch steps detected on Pass 3: {non_idempotent}", file=sys.stderr)
        return 1

    print(f"\n[PASS] 100% of C++ hooks & GN targets verified cleanly against Chromium {args.tag}!")
    if tmp_obj:
        tmp_obj.cleanup()
    return 0


if __name__ == "__main__":
    sys.exit(main())

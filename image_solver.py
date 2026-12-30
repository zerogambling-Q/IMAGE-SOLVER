#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IMAGE SOLVER (v2)
=================
Forensic triage helper for CTF challenges that hide a password/flag
inside an image file (PNG/JPG/JPEG) or inside a raw disk/filesystem
image or directory (.img, Android data dumps, etc).

Core engine wraps standard Kali Linux tools:
  file, exiftool, xxd, strings, binwalk, foremost, steghide, zsteg,
  mount/losetup, find, sqlite3, cmp/diff

Built-in (pure Python, no extra CLI tools needed) extras:
  - PNG/JPEG trailing-data detector (appended hidden data after EOF)
  - Embedded zip/rar/7z/gzip signature scanner + auto-extract
    (including brute-forcing a classic-encrypted zip's password)
  - Hash-candidate identifier (MD5/SHA1/SHA224/SHA256/SHA384/SHA512)
    with a ready-to-paste hashcat mode
  - Android lock-pattern brute-forcer (gesture.key, SHA-1, offline)
  - Android PIN brute-forcer (password.key, digits only, offline)
  - Recursive deep-scan: any image found inside a mounted/extracted
    directory is analyzed too

Optional (only runs if the Python package is installed):
  - Visual pixel-diff between two images (needs: Pillow)
  - LSB bit-plane extraction, a classic PNG stego technique (needs: Pillow)
  - QR / barcode decoding, including on extracted LSB planes
    (needs: Pillow + pyzbar, and the system zbar library)

USE ONLY on files you are authorized to analyze (CTF challenge files,
your own devices, or systems you have explicit permission to test).

See the accompanying usage guide for full walkthroughs. Quick start:

  sudo python3 image_solver.py chall.png
  sudo python3 image_solver.py part1.jpg part2.jpg
  sudo python3 image_solver.py data.img --mount-name android_dump
  python3 image_solver.py ./extracted_data
  sudo python3 image_solver.py chall.jpg --wordlist /usr/share/wordlists/rockyou.txt

Install everything this tool can use:
  sudo apt install -y file exiftool xxd binwalk foremost steghide \
      sqlite3 ruby-zsteg coreutils util-linux zbar-tools
  pip install Pillow pyzbar --break-system-packages
"""

import argparse
import hashlib
import itertools
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from datetime import datetime

# ---------------------------------------------------------------------------
# Optional dependencies
# ---------------------------------------------------------------------------
try:
    from PIL import Image, ImageChops
    HAVE_PIL = True
except ImportError:
    HAVE_PIL = False

try:
    from pyzbar.pyzbar import decode as zbar_decode
    HAVE_PYZBAR = True
except ImportError:
    HAVE_PYZBAR = False


# ---------------------------------------------------------------------------
# Colors / output helpers
# ---------------------------------------------------------------------------
class C:
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    END = "\033[0m"


def _c(msg, color):
    return f"{color}{msg}{C.END}"


class Reporter:
    """Collects findings and prints important ones in blue. Everything
    is also written to a plain-text report file."""

    def __init__(self, report_path):
        self.report_path = report_path
        self.important_findings = []
        self._fh = open(report_path, "a", encoding="utf-8")

    def _write(self, text):
        self._fh.write(text + "\n")
        self._fh.flush()

    def section(self, title):
        bar = "=" * 70
        print(f"\n{C.BOLD}{bar}\n {title}\n{bar}{C.END}")
        self._write(f"\n{bar}\n {title}\n{bar}")

    def info(self, msg):
        print(f"  {msg}")
        self._write(f"[info] {msg}")

    def warn(self, msg):
        print(_c(f"  [!] {msg}", C.YELLOW))
        self._write(f"[warn] {msg}")

    def error(self, msg):
        print(_c(f"  [x] {msg}", C.RED))
        self._write(f"[error] {msg}")

    def important(self, msg):
        """Important findings are printed in blue, as requested."""
        print(_c(f"  [*] {msg}", C.BLUE))
        self._write(f"[IMPORTANT] {msg}")
        self.important_findings.append(msg)

    def raw(self, label, text, max_chars=4000):
        if not text:
            return
        trimmed = text if len(text) <= max_chars else text[:max_chars] + "\n...[truncated]..."
        self._write(f"--- {label} ---\n{trimmed}\n")

    def summary(self):
        self.section("SUMMARY OF FINDINGS")
        if not self.important_findings:
            print(_c("  No high-value findings flagged automatically — inspect the", C.DIM))
            print(_c("  full report and raw tool output manually.", C.DIM))
        else:
            for i, f in enumerate(self.important_findings, 1):
                print(_c(f"  {i}. {f}", C.BLUE))
        print(f"\n  Full report saved to: {self.report_path}")

    def close(self):
        self._fh.close()


BANNER = r"""
#######################################################################
#                                                                     #
#                        I M A G E   S O L V E R                     #
#                                   v2                                #
#                                                                     #
#        CTF image & disk-image forensic triage helper (Kali)        #
#  file/exiftool/xxd/binwalk/foremost/steghide/zsteg/mount/find/sqlite#
#    + built-in: trailing-data, archive carving, hash ID, pattern/   #
#      PIN cracking, LSB bit-planes, QR decode, visual pixel-diff    #
#                                                                     #
#        For CTF practice / authorized forensic use only.            #
#                                                                     #
#######################################################################
"""


def print_banner():
    print(_c(BANNER, C.CYAN))


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------
def which(tool):
    return shutil.which(tool)


def run_cmd(cmd, timeout=60, input_text=None):
    """Run a command, never raise. Returns (ok, stdout, stderr)."""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, input=input_text,
        )
        return proc.returncode == 0, proc.stdout, proc.stderr
    except FileNotFoundError:
        return False, "", f"tool not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return False, "", f"timed out: {' '.join(cmd)}"
    except Exception as e:
        return False, "", str(e)


def is_root():
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


TOOLS_USED = [
    "file", "exiftool", "xxd", "strings", "binwalk", "foremost",
    "steghide", "zsteg", "mount", "losetup", "find", "sqlite3", "cmp",
]


def check_tools(reporter):
    reporter.section("TOOL / LIBRARY AVAILABILITY CHECK")
    missing = []
    for t in TOOLS_USED:
        path = which(t)
        if path:
            reporter.info(f"{t:<10} OK  ({path})")
        else:
            missing.append(t)
            reporter.warn(f"{t:<10} MISSING - related features will be skipped")
    reporter.info(f"{'Pillow':<10} {'OK' if HAVE_PIL else 'MISSING'}"
                  f"{'' if HAVE_PIL else ' - visual-diff/LSB extraction disabled'}")
    reporter.info(f"{'pyzbar':<10} {'OK' if HAVE_PYZBAR else 'MISSING'}"
                  f"{'' if HAVE_PYZBAR else ' - QR/barcode decoding disabled'}")
    if missing:
        reporter.info("Install missing CLI tools, e.g.:")
        reporter.info("  sudo apt install -y " + " ".join(
            {"zsteg": "ruby-zsteg"}.get(m, m) for m in missing
        ))
    if not HAVE_PIL or not HAVE_PYZBAR:
        reporter.info("Install missing Python libs, e.g.:")
        reporter.info("  pip install Pillow pyzbar --break-system-packages")


# ---------------------------------------------------------------------------
# Hash candidate identification
# ---------------------------------------------------------------------------
HASH_LENGTH_MAP = {32: "MD5", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}
HASHCAT_MODE = {32: "-m 0", 40: "-m 100", 56: "-m 1300", 64: "-m 1400", 96: "-m 10800", 128: "-m 1700"}


def identify_hash_candidates(text, reporter, source_label):
    if not text:
        return
    seen = set()
    for length in sorted(HASH_LENGTH_MAP, reverse=True):
        pattern = re.compile(rf"(?<![a-fA-F0-9])[a-fA-F0-9]{{{length}}}(?![a-fA-F0-9])")
        for m in pattern.finditer(text):
            token = m.group(0)
            if token in seen:
                continue
            seen.add(token)
            reporter.important(
                f"Possible {HASH_LENGTH_MAP[length]} hash in {source_label}: {token} "
                f"(try: hashcat {HASHCAT_MODE[length]} '{token}' <wordlist>)"
            )


# ---------------------------------------------------------------------------
# Embedded archive detection + extraction
# ---------------------------------------------------------------------------
ARCHIVE_SIGNATURES = [
    (b"PK\x03\x04", "zip"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b\x08", "gzip"),
]


def try_extract_zip(zpath, outdir, reporter, passphrases):
    try:
        zf = zipfile.ZipFile(zpath)
    except zipfile.BadZipFile:
        reporter.warn(f"{zpath}: not a valid zip (carve offset may need adjusting).")
        return
    names = zf.namelist()
    reporter.info(f"zip contents of {os.path.basename(zpath)}: {names}")
    target_dir = os.path.join(outdir, f"zip_extracted_{os.path.basename(zpath)}")
    try:
        zf.extractall(target_dir)
        reporter.important(f"Extracted zip (no password) -> {target_dir}")
        return
    except RuntimeError:
        pass
    reporter.info("Zip is password protected — trying built-in/wordlist passphrases "
                  "(classic ZipCrypto only; AES-encrypted zips need `zip2john`+`john`).")
    for pw in passphrases:
        try:
            zf.extractall(target_dir, pwd=pw.encode())
            reporter.important(f"Zip password cracked for {os.path.basename(zpath)}: '{pw}' -> {target_dir}")
            return
        except Exception:
            continue
    reporter.warn(f"Zip password for {os.path.basename(zpath)} not found in tried list.")


def detect_embedded_archives(path, outdir, reporter, passphrases):
    with open(path, "rb") as f:
        data = f.read()
    for sig, name in ARCHIVE_SIGNATURES:
        idx = data.find(sig)
        if idx > 0:  # offset 0 would mean the file itself IS that archive
            reporter.important(
                f"Embedded {name.upper()} signature found at offset {idx} inside "
                f"{os.path.basename(path)} — looks like an appended archive."
            )
            carved = data[idx:]
            carve_path = os.path.join(outdir, f"carved_{name}_{os.path.basename(path)}.{name}")
            with open(carve_path, "wb") as g:
                g.write(carved)
            reporter.info(f"Carved to {carve_path}")
            if name == "zip":
                try_extract_zip(carve_path, outdir, reporter, passphrases)
            elif which("7z") and name in ("7z", "rar"):
                ok, out, err = run_cmd(["7z", "x", f"-o{outdir}/{name}_extracted", carve_path])
                reporter.raw(f"7z x {carve_path}", out or err)
            elif name == "gzip" and which("gunzip"):
                ok, out, err = run_cmd(["gunzip", "-k", "-f", carve_path])
                reporter.raw(f"gunzip {carve_path}", out or err)


# ---------------------------------------------------------------------------
# Image file analysis (PNG / JPG / JPEG)
# ---------------------------------------------------------------------------
DEFAULT_STEGHIDE_PASSPHRASES = [
    "", "ctf", "flag", "password", "stego", "steganography", "forensic",
    "secret", "hidden", "admin", "123456",
]


def check_magic_bytes(path, reporter):
    with open(path, "rb") as f:
        head = f.read(16)
    ext = os.path.splitext(path)[1].lower()
    sig_map = {b"\x89PNG\r\n\x1a\n": "png", b"\xff\xd8\xff": "jpeg"}
    detected = None
    for sig, name in sig_map.items():
        if head.startswith(sig):
            detected = name
            break
    if detected is None:
        reporter.warn(
            f"Header of {os.path.basename(path)} does not match PNG or JPEG "
            f"magic bytes (got {head[:4].hex()}). Extension may be faked — "
            f"check `file` output below."
        )
    elif (detected == "png" and ext != ".png") or (detected == "jpeg" and ext not in (".jpg", ".jpeg")):
        reporter.important(
            f"{os.path.basename(path)}: real content is {detected.upper()} but "
            f"extension is '{ext}' — mismatched extension, classic CTF trick."
        )
    return detected


def find_trailing_data(path, outdir, reporter, filetype):
    with open(path, "rb") as f:
        data = f.read()
    end = None
    if filetype == "png":
        idx = data.rfind(b"IEND")
        if idx != -1:
            end = idx + 4 + 4
    elif filetype == "jpeg":
        idx = data.rfind(b"\xff\xd9")
        if idx != -1:
            end = idx + 2
    if end is None or end >= len(data):
        return
    trailing = data[end:]
    out_path = os.path.join(outdir, f"trailing_{os.path.basename(path)}.bin")
    with open(out_path, "wb") as f:
        f.write(trailing)
    reporter.important(
        f"{len(trailing)} bytes of extra data appended after "
        f"{'IEND' if filetype == 'png' else 'the EOI marker'} of {os.path.basename(path)}. "
        f"Saved to {out_path}."
    )


def run_exiftool(path, reporter):
    if not which("exiftool"):
        return
    ok, out, err = run_cmd(["exiftool", path])
    reporter.raw(f"exiftool {path}", out or err)
    if ok and out:
        for kw in ("comment", "password", "flag", "key", "author", "description"):
            for line in out.splitlines():
                if kw in line.lower():
                    reporter.important(f"exiftool metadata hit in {os.path.basename(path)}: {line.strip()}")
        identify_hash_candidates(out, reporter, f"exiftool output of {os.path.basename(path)}")


def run_xxd(path, reporter, n_bytes=256):
    if not which("xxd"):
        return
    ok, out, err = run_cmd(["xxd", "-l", str(n_bytes), path])
    reporter.raw(f"xxd (first {n_bytes} bytes) {path}", out or err)
    ok2, out2, err2 = run_cmd(["bash", "-c", f"xxd '{path}' | tail -n 10"])
    reporter.raw(f"xxd (tail) {path}", out2 or err2)


def run_strings_scan(path, reporter):
    if not which("strings"):
        return
    ok, out, err = run_cmd(["strings", "-n", "6", path])
    reporter.raw(f"strings {path}", out)
    if ok and out:
        keywords = ["flag{", "ctf{", "password", "passwd", "secret", "key="]
        for h in [l for l in out.splitlines() if any(k in l.lower() for k in keywords)][:15]:
            reporter.important(f"strings hit in {os.path.basename(path)}: {h.strip()[:120]}")
        identify_hash_candidates(out, reporter, f"strings output of {os.path.basename(path)}")


def run_binwalk(path, outdir, reporter):
    if not which("binwalk"):
        return
    extract_dir = os.path.join(outdir, f"binwalk_{os.path.basename(path)}")
    os.makedirs(extract_dir, exist_ok=True)
    ok, out, err = run_cmd(["binwalk", path], timeout=120)
    reporter.raw(f"binwalk signatures {path}", out or err)
    ok2, out2, err2 = run_cmd(["binwalk", "--run-as=root", "-e", "-C", extract_dir, path], timeout=180)
    if not ok2:
        ok2, out2, err2 = run_cmd(["binwalk", "-e", "-C", extract_dir, path], timeout=180)
    extracted_files = [os.path.join(r, fn) for r, _, fs in os.walk(extract_dir) for fn in fs]
    if extracted_files:
        reporter.important(
            f"binwalk carved {len(extracted_files)} embedded file(s) out of "
            f"{os.path.basename(path)} -> {extract_dir}"
        )
        for f in extracted_files[:10]:
            reporter.info(f"  carved: {f}")


def run_foremost(path, outdir, reporter):
    if not which("foremost"):
        return
    fdir = os.path.join(outdir, f"foremost_{os.path.basename(path)}")
    ok, out, err = run_cmd(["foremost", "-i", path, "-o", fdir], timeout=180)
    if ok:
        count = sum(len(files) for _, _, files in os.walk(fdir))
        if count:
            reporter.important(f"foremost carved {count} file(s) from {os.path.basename(path)} -> {fdir}")


def run_steghide(path, outdir, reporter, passphrases, max_tries):
    if not which("steghide"):
        return
    ok, out, err = run_cmd(["steghide", "info", path, "-p", ""])
    reporter.raw(f"steghide info {path}", out or err)
    tried = 0
    for pw in passphrases:
        if tried >= max_tries:
            reporter.warn(f"steghide: reached --max-tries ({max_tries}) without success.")
            break
        tried += 1
        out_path = os.path.join(outdir, f"steghide_extracted_{os.path.basename(path)}.bin")
        ok, out, err = run_cmd(["steghide", "extract", "-sf", path, "-p", pw, "-xf", out_path, "-f"])
        if ok:
            reporter.important(
                f"steghide SUCCESS on {os.path.basename(path)} with passphrase '{pw}' -> {out_path}"
            )
            return
    if tried:
        reporter.info(f"steghide: tried {tried} passphrase(s), no hit.")


def run_zsteg(path, reporter):
    if not which("zsteg") or not path.lower().endswith((".png", ".bmp")):
        return
    ok, out, err = run_cmd(["zsteg", "-a", path], timeout=120)
    reporter.raw(f"zsteg -a {path}", out or err)
    if ok and out:
        for line in out.splitlines():
            low = line.lower()
            if "flag{" in low or "ctf{" in low or "password" in low:
                reporter.important(f"zsteg hit in {os.path.basename(path)}: {line.strip()[:150]}")


def run_qr_decode(path, reporter, label=None):
    if not (HAVE_PIL and HAVE_PYZBAR):
        return
    try:
        results = zbar_decode(Image.open(path))
    except Exception as e:
        reporter.info(f"QR/barcode decode failed on {path}: {e}")
        return
    for r in results:
        try:
            data = r.data.decode(errors="replace")
        except Exception:
            data = str(r.data)
        reporter.important(f"Barcode/QR ({r.type}) decoded from {label or path}: {data}")


def extract_bit_planes(path, outdir, reporter, args):
    if not HAVE_PIL:
        reporter.warn("Pillow not installed — skipping LSB bit-plane extraction "
                      "(pip install Pillow --break-system-packages).")
        return
    if not path.lower().endswith(".png"):
        return
    try:
        im = Image.open(path).convert("RGB")
    except Exception as e:
        reporter.warn(f"Could not open {path} with Pillow: {e}")
        return
    base = os.path.splitext(os.path.basename(path))[0]
    r, g, b = im.split()
    planes = {}
    for name, ch in (("R", r), ("G", g), ("B", b)):
        bit0 = Image.eval(ch, lambda x: (x & 1) * 255)
        out_path = os.path.join(outdir, f"lsb_{name}_{base}.png")
        bit0.save(out_path)
        planes[name] = bit0
    combined_path = os.path.join(outdir, f"lsb_combined_{base}.png")
    Image.merge("RGB", (planes["R"], planes["G"], planes["B"])).save(combined_path)
    reporter.important(
        f"Extracted LSB bit-planes of {os.path.basename(path)} -> "
        f"lsb_R/G/B_{base}.png + lsb_combined_{base}.png. Open these — hidden "
        f"text/images/QR codes are often visible here."
    )
    if not args.no_qr:
        run_qr_decode(combined_path, reporter, label=f"LSB combined plane of {path}")


def analyze_image(path, outdir, reporter, args):
    reporter.section(f"ANALYZING IMAGE FILE: {path}")
    if not os.path.isfile(path):
        reporter.error(f"Not a file: {path}")
        return

    ok, out, err = run_cmd(["file", path])
    reporter.info(f"file: {out.strip() if ok else err}")
    reporter.raw("file", out or err)

    filetype = check_magic_bytes(path, reporter)

    # 1. try extraction first
    run_binwalk(path, outdir, reporter)
    run_foremost(path, outdir, reporter)
    detect_embedded_archives(path, outdir, reporter, args.passphrases)

    # 2. fallback / always-useful: metadata + xxd + trailing data check
    run_exiftool(path, reporter)
    run_xxd(path, reporter)
    if filetype:
        find_trailing_data(path, outdir, reporter, filetype)

    # 3. strings + stego tools
    run_strings_scan(path, reporter)
    run_steghide(path, outdir, reporter, args.passphrases, args.max_tries)
    run_zsteg(path, reporter)

    # 4. pure-python extras
    if not args.no_qr:
        run_qr_decode(path, reporter)
    if not args.no_lsb:
        extract_bit_planes(path, outdir, reporter, args)


def visual_diff(path1, path2, outdir, reporter):
    if not HAVE_PIL:
        reporter.warn("Pillow not installed — skipping visual pixel-diff "
                      "(pip install Pillow --break-system-packages).")
        return
    try:
        im1 = Image.open(path1).convert("RGB")
        im2 = Image.open(path2).convert("RGB")
    except Exception as e:
        reporter.warn(f"Could not open images for visual diff: {e}")
        return
    if im1.size != im2.size:
        reporter.warn(f"Images differ in dimensions ({im1.size} vs {im2.size}) — "
                      f"diffing the overlapping top-left region only.")
        w, h = min(im1.width, im2.width), min(im1.height, im2.height)
        im1, im2 = im1.crop((0, 0, w, h)), im2.crop((0, 0, w, h))
    diff = ImageChops.difference(im1, im2)
    bbox = diff.getbbox()
    if bbox is None:
        reporter.info("Visual diff: images are pixel-identical.")
        return
    amplified = Image.eval(diff, lambda x: min(255, x * 20))
    amp_path = os.path.join(outdir, "visual_diff_amplified.png")
    amplified.save(amp_path)
    crop_path = os.path.join(outdir, "visual_diff_cropped.png")
    diff.crop(bbox).save(crop_path)
    reporter.important(
        f"Pixel differences found, bounding box {bbox}. Amplified diff saved to "
        f"{amp_path}, cropped region saved to {crop_path} — flags are sometimes "
        f"drawn directly as subtle pixel changes."
    )


def compare_files(path1, path2, outdir, reporter, args):
    reporter.section(f"COMPARING {os.path.basename(path1)} vs {os.path.basename(path2)}")
    s1, s2 = os.path.getsize(path1), os.path.getsize(path2)
    reporter.info(f"sizes: {s1} bytes vs {s2} bytes")
    if which("cmp"):
        ok, out, err = run_cmd(["cmp", "-l", path1, path2], timeout=60)
        reporter.raw("cmp -l", out or err)
        if out:
            reporter.important(
                f"Files differ at {len(out.splitlines())} byte offset(s) — small, "
                f"localized diffs often mean hidden data was patched in."
            )
        elif s1 == s2:
            reporter.info("Files are byte-for-byte identical.")
    if which("diff"):
        ok, out, err = run_cmd(["diff", path1, path2])
        reporter.raw("diff", out or err)
    if not args.no_visual_diff:
        visual_diff(path1, path2, outdir, reporter)


# ---------------------------------------------------------------------------
# Android offline cracking (gesture.key / password.key)
# ---------------------------------------------------------------------------
def crack_android_pattern(target_hash, reporter, timeout_sec=60):
    """Brute-forces all valid Android unlock-pattern cell sequences
    (length 4-9 over a 3x3 grid, cells 0-8) against a SHA-1 hash."""
    start = time.time()
    attempts = 0
    for length in range(4, 10):
        for perm in itertools.permutations(range(9), length):
            attempts += 1
            if attempts % 50000 == 0 and (time.time() - start) > timeout_sec:
                reporter.warn(f"Pattern brute force stopped after {timeout_sec}s timeout, {attempts} tried.")
                return None
            if hashlib.sha1(bytes(perm)).digest() == target_hash:
                pretty = "-".join(str(p + 1) for p in perm)
                reporter.important(
                    f"ANDROID PATTERN CRACKED: cell sequence {pretty} "
                    f"(grid numbered 1-9 left-to-right, top-to-bottom)"
                )
                return perm
    reporter.warn(f"Exhausted all {attempts} pattern permutations (length 4-9), no match.")
    return None


def crack_pin_bruteforce(target_hash, reporter, max_length=6, timeout_sec=60):
    """Brute-forces digit-only PINs of length 1..max_length against a SHA-1 hash."""
    start = time.time()
    attempts = 0
    for length in range(1, max_length + 1):
        for combo in itertools.product("0123456789", repeat=length):
            pin = "".join(combo)
            attempts += 1
            if attempts % 100000 == 0 and (time.time() - start) > timeout_sec:
                reporter.warn(f"PIN brute force stopped after {timeout_sec}s timeout at length {length}.")
                return None
            if hashlib.sha1(pin.encode()).digest() == target_hash:
                reporter.important(f"PIN CRACKED: {pin}")
                return pin
    reporter.warn(f"PIN brute force exhausted up to length {max_length} digits, no match.")
    return None


def analyze_keyfile(path, reporter, args):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        reporter.error(f"Could not read {path}: {e}")
        return
    length = len(data)
    reporter.info(f"{path}: {length} bytes, hex={data.hex()}")
    name = os.path.basename(path).lower()

    if length == 20:
        reporter.important(
            f"{path}: 20 bytes — raw SHA-1. For gesture.key this is SHA-1 of the "
            f"pattern (sequence of cell indices 0-8); for a PIN-based password.key "
            f"it's SHA-1 of the PIN."
        )
        if not args.no_pattern_crack:
            reporter.info(f"Attempting offline Android pattern brute-force "
                          f"(budget {args.pattern_timeout}s)...")
            if crack_android_pattern(data, reporter, args.pattern_timeout) is None and "gesture" not in name:
                reporter.info("Also trying as a digit PIN hash...")
                crack_pin_bruteforce(data, reporter, args.pin_max_length, args.pattern_timeout)
    elif length == 36:
        sha1_half = data[:20]
        reporter.important(
            f"{path}: 36 bytes — legacy password.key format (20-byte SHA-1 + "
            f"16-byte MD5 of the PIN/password). SHA-1 half: {sha1_half.hex()}"
        )
        if not args.no_pattern_crack:
            reporter.info(f"Attempting offline digit-PIN brute-force up to length "
                          f"{args.pin_max_length} (budget {args.pattern_timeout}s)...")
            crack_pin_bruteforce(sha1_half, reporter, args.pin_max_length, args.pattern_timeout)
    elif "gesture" in name or "password" in name:
        reporter.info("Unusual length for a standard Android key file — inspect manually, "
                      "format may differ by Android version/OEM.")


# ---------------------------------------------------------------------------
# Directory / raw disk image (.img) analysis
# ---------------------------------------------------------------------------
KNOWN_FILENAMES = [
    "password.key", "gesture.key", "locksettings.db", "locksettings.db-wal",
    "locksettings.db-shm", "settings.db", "accounts.db", "accounts.db-wal",
    "device_policies.xml", "signin.db", "credential.db", "keystore.bks",
    "shadow", "passwd", "id_rsa", "id_rsa.pub", "id_ed25519", ".bash_history",
    "wp-config.php", ".env",
]
KNOWN_PATTERNS = [
    "*.kdbx", "*.pem", "*.key", "*.db", "*.sqlite", "*.sqlite3",
    "flag*", "*.ovpn", "*.asc", "*.gpg", "*.zip", "*.rar", "*.7z",
    "*.p12", "*.jks", "*.cer",
]


def make_mount_point(mount_name):
    mount_point = os.path.join("/mnt", mount_name)
    os.makedirs(mount_point, exist_ok=True)
    return mount_point


def try_mount_variants(img_path, mount_point, outdir, reporter):
    if not is_root():
        reporter.warn("Not running as root — skipping mount attempts. Re-run with sudo, "
                      "or pass an already-mounted/extracted directory instead.")
        return False
    if not which("mount"):
        reporter.warn("`mount` not available — skipping mount step.")
        return False

    attempts = [["mount", "-o", "loop,ro", img_path, mount_point]]
    for fstype in ("ext4", "ext3", "ext2", "vfat", "ntfs", "exfat", "hfsplus"):
        attempts.append(["mount", "-o", "loop,ro", "-t", fstype, img_path, mount_point])

    for cmd in attempts:
        ok, out, err = run_cmd(cmd, timeout=30)
        if ok:
            reporter.important(f"Mounted {img_path} -> {mount_point} ({' '.join(cmd)})")
            return True

    reporter.warn("Direct loop mount failed on every filesystem type tried.")
    if which("fdisk"):
        ok, out, err = run_cmd(["fdisk", "-lu", img_path])
        reporter.raw("fdisk -lu", out or err)
        if ok and out:
            reporter.info("fdisk shows partition info above — image may be a full disk "
                          "image with an offset. Try: losetup -Pf <img>; then mount the "
                          "resulting /dev/loopXpN partition manually.")
    if which("binwalk"):
        reporter.info("As a non-mount fallback, running binwalk -e on the image to carve "
                      "out any recognizable filesystem/files directly.")
        run_binwalk(img_path, outdir, reporter)
    return False


def build_find_command(root):
    expr = []
    for n in KNOWN_FILENAMES + KNOWN_PATTERNS:
        expr += ["-iname", n, "-o"]
    expr = expr[:-1]
    return ["find", root, "-xdev", "-type", "f", "("] + expr + [")"]


def find_artifacts(root, reporter):
    reporter.section(f"SEARCHING FOR KNOWN CTF/FORENSIC ARTIFACTS UNDER {root}")
    if not which("find"):
        reporter.warn("`find` not available.")
        return []
    ok, out, err = run_cmd(build_find_command(root), timeout=120)
    reporter.raw("find (targeted)", out or err)
    hits = [l for l in out.splitlines() if l.strip()] if ok else []
    for h in hits:
        reporter.important(f"Found artifact: {h}")
    if not hits:
        reporter.info("No known artifact filenames matched — browsing the tree manually "
                      "may still turn up something `find` missed (renamed files, etc).")
    return hits


def find_and_scan_images(root, outdir, reporter, args):
    if args.no_deep_scan or not which("find"):
        return
    cmd = ["find", root, "-xdev", "-type", "f",
           "(", "-iname", "*.png", "-o", "-iname", "*.jpg", "-o", "-iname", "*.jpeg", ")"]
    ok, out, err = run_cmd(cmd, timeout=60)
    if not ok or not out.strip():
        return
    images = [l for l in out.splitlines() if l.strip()][: args.max_images_in_container]
    if not images:
        return
    reporter.section(f"DEEP-SCANNING {len(images)} IMAGE FILE(S) FOUND INSIDE CONTAINER")
    for img in images:
        try:
            analyze_image(img, outdir, reporter, args)
        except Exception as e:
            reporter.error(f"Deep-scan failed on {img}: {e}")


def dump_sqlite(path, reporter):
    if not which("sqlite3"):
        return
    reporter.info(f"--- sqlite3 dump: {path} ---")
    ok, out, err = run_cmd(["sqlite3", path, ".tables"])
    if not ok or not out.strip():
        reporter.info(f"  not a valid sqlite3 database, or no tables (err: {err.strip()})")
        return
    reporter.raw(f"sqlite3 .tables {path}", out)
    tables = out.split()

    ok, out, err = run_cmd(["sqlite3", path, ".schema"])
    reporter.raw(f"sqlite3 .schema {path}", out or err)

    for t in tables:
        ok, out, err = run_cmd(["sqlite3", path, f'SELECT * FROM "{t}" LIMIT 50;'])
        reporter.raw(f"sqlite3 SELECT * FROM {t}", out or err)
        if ok and out:
            for kw in ("pattern", "password", "pin", "lock", "key", "flag", "secret"):
                for line in out.splitlines():
                    if kw in line.lower():
                        reporter.important(
                            f"sqlite3 hit in table '{t}' of {os.path.basename(path)}: {line.strip()[:150]}"
                        )
            identify_hash_candidates(out, reporter, f"table '{t}' of {os.path.basename(path)}")

    for probe_table in ("locksettings", "secure", "system", "global"):
        q = (f'SELECT * FROM "{probe_table}" WHERE name LIKE \'%pattern%\' OR '
             f"name LIKE '%password%' OR name LIKE '%pin%' OR name LIKE '%lock%';")
        ok, out, err = run_cmd(["sqlite3", path, q])
        if ok and out.strip():
            reporter.important(
                f"Targeted query on table '{probe_table}' in {os.path.basename(path)} "
                f"returned rows: {out.strip()[:200]}"
            )


def analyze_container(path, reporter, outdir, args):
    reporter.section(f"ANALYZING CONTAINER: {path}")
    mount_point = None
    mounted_here = False

    if os.path.isdir(path):
        root = path
        reporter.info(f"{path} is already a directory — scanning it directly.")
    elif os.path.isfile(path):
        ok, out, err = run_cmd(["file", path])
        reporter.raw("file", out or err)
        mount_name = args.mount_name or (os.path.splitext(os.path.basename(path))[0] + "_mnt")
        mount_point = make_mount_point(mount_name)
        reporter.info(f"Mount point created: {mount_point}")
        if args.no_mount:
            reporter.info("--no-mount set, skipping mount attempts.")
            root = mount_point
        else:
            mounted_here = try_mount_variants(path, mount_point, outdir, reporter)
            root = mount_point
    else:
        reporter.error(f"Path does not exist: {path}")
        return

    hits = find_artifacts(root, reporter)
    for h in hits:
        low = h.lower()
        if low.endswith((".zip", ".rar", ".7z")):
            if low.endswith(".zip"):
                try_extract_zip(h, outdir, reporter, args.passphrases)
            continue
        if low.endswith((".db", ".sqlite", ".sqlite3")) or "locksettings" in low:
            dump_sqlite(h, reporter)
        if "gesture.key" in low or "password.key" in low:
            analyze_keyfile(h, reporter, args)

    find_and_scan_images(root, outdir, reporter, args)

    if mounted_here and not args.keep:
        ok, out, err = run_cmd(["umount", mount_point])
        reporter.info(f"Unmounted {mount_point}" if ok else f"Could not unmount {mount_point}: {err.strip()}")
    elif mounted_here and args.keep:
        reporter.info(f"--keep set, leaving {mount_point} mounted.")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def build_arg_parser():
    p = argparse.ArgumentParser(
        prog="image_solver.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=__doc__,
    )
    p.add_argument("targets", nargs="+",
                    help="One or two image files (png/jpg/jpeg), and/or one "
                         "directory or raw .img file to mount and scan.")
    p.add_argument("-m", "--mount-name", default=None,
                    help="Name for the auto-created mount folder under /mnt/.")
    p.add_argument("-o", "--output-dir", default=None,
                    help="Where to put reports/extracted files "
                         "(default: ./image_solver_output_<timestamp>/).")
    p.add_argument("--wordlist", default=None,
                    help="Wordlist to try as steghide/zip passphrases "
                         "(e.g. /usr/share/wordlists/rockyou.txt).")
    p.add_argument("--max-tries", type=int, default=2000,
                    help="Max passphrases to try on steghide/zip (default 2000).")
    p.add_argument("--no-mount", action="store_true",
                    help="Don't attempt to mount .img targets.")
    p.add_argument("--keep", action="store_true",
                    help="Leave mounted filesystem images mounted after the run.")
    p.add_argument("--no-visual-diff", action="store_true",
                    help="Skip Pillow-based pixel diff between two images.")
    p.add_argument("--no-lsb", action="store_true",
                    help="Skip LSB bit-plane extraction for PNG files.")
    p.add_argument("--no-qr", action="store_true",
                    help="Skip QR/barcode decode attempts.")
    p.add_argument("--no-pattern-crack", action="store_true",
                    help="Skip automatic Android pattern/PIN offline brute force.")
    p.add_argument("--pattern-timeout", type=int, default=60,
                    help="Seconds budget for pattern/PIN brute force (default 60).")
    p.add_argument("--pin-max-length", type=int, default=6,
                    help="Max digit-only PIN length to brute force (default 6).")
    p.add_argument("--no-deep-scan", action="store_true",
                    help="Don't recursively analyze images found inside a container.")
    p.add_argument("--max-images-in-container", type=int, default=5,
                    help="Cap on how many images inside a container get deep-scanned (default 5).")
    return p


def main():
    args = build_arg_parser().parse_args()

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = args.output_dir or f"./image_solver_output_{ts}"
    os.makedirs(outdir, exist_ok=True)
    report_path = os.path.join(outdir, "report.txt")

    print_banner()
    reporter = Reporter(report_path)
    reporter.info(f"Run started {datetime.now().isoformat()}  |  output dir: {outdir}")
    if not is_root():
        reporter.warn("Not running as root — mounting .img files will be skipped. "
                      "Re-run with sudo for full functionality.")

    check_tools(reporter)

    passphrases = list(DEFAULT_STEGHIDE_PASSPHRASES)
    if args.wordlist:
        try:
            with open(args.wordlist, "r", errors="ignore") as f:
                passphrases = [line.rstrip("\n") for line in f]
            reporter.info(f"Loaded {len(passphrases)} passphrase(s) from {args.wordlist}")
        except OSError as e:
            reporter.error(f"Could not read wordlist {args.wordlist}: {e}")
    args.passphrases = passphrases

    image_targets, container_targets = [], []
    for t in args.targets:
        if os.path.isdir(t):
            container_targets.append(t)
        elif os.path.isfile(t):
            if t.lower().endswith((".png", ".jpg", ".jpeg")):
                image_targets.append(t)
            else:
                container_targets.append(t)
        else:
            reporter.error(f"Target not found: {t}")

    for img in image_targets:
        try:
            analyze_image(img, outdir, reporter, args)
        except Exception as e:
            reporter.error(f"Unhandled error analyzing {img}: {e}")

    if len(image_targets) == 2:
        try:
            compare_files(image_targets[0], image_targets[1], outdir, reporter, args)
        except Exception as e:
            reporter.error(f"Unhandled error comparing images: {e}")

    for cont in container_targets:
        try:
            analyze_container(cont, reporter, outdir, args)
        except Exception as e:
            reporter.error(f"Unhandled error analyzing {cont}: {e}")

    reporter.summary()
    reporter.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)

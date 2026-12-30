# IMAGE SOLVER (v2) — Usage Guide

IMAGE SOLVER is an open-source Python-based forensic triage helper for CTF image challenges and authorized examination of image files, directories, and raw disk images.

Repository: <https://github.com/zerogambling-Q/IMAGE-SOLVER>

> **Authorized use only:** Use this tool only with CTF challenge files, data from devices you own, or systems and data you have explicit permission to examine. Do not use it to access another person's device, accounts, or private data.

## Table of Contents

- [1. Overview](#1-overview)
- [2. Features and Limitations](#2-features-and-limitations)
- [3. Requirements](#3-requirements)
- [4. Installation](#4-installation)
- [5. Basic Usage](#5-basic-usage)
- [6. Command-Line Options](#6-command-line-options)
- [7. Workflows and Examples](#7-workflows-and-examples)
- [8. Output Files](#8-output-files)
- [9. Troubleshooting](#9-troubleshooting)
- [10. Safety and Legal Notice](#10-safety-and-legal-notice)

## 1. Overview

`image_solver.py` combines common command-line forensic utilities with built-in Python checks. It can examine PNG, JPG, and JPEG files; compare two images; and search a directory or a raw disk-image file for selected forensic artifacts.

The program prints progress and notable findings to the terminal. It also writes command output, warnings, and findings to `report.txt` in the run's output directory.

IMAGE SOLVER is a triage aid, not a replacement for manual analysis. A result marked as important is a lead to investigate, not proof that a file contains a flag or malicious content.

## 2. Features and Limitations

### Image analysis

For each supported image target, the script can:

- Identify the file type using the system `file` utility and check PNG/JPEG magic bytes.
- Use `binwalk` and `foremost` to look for and extract embedded data.
- Search for ZIP, RAR, 7z, and gzip signatures embedded after the start of a file, then carve the data from the detected offset. ZIP extraction is handled by Python; RAR/7z extraction requires `7z`; gzip extraction requires `gunzip`.
- Read metadata with `exiftool` and inspect the file's beginning and tail with `xxd`.
- Detect data appended after the PNG `IEND` or JPEG EOI marker.
- Search printable strings and identify text candidates that match common MD5, SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512 hexadecimal lengths.
- Try `steghide` with its built-in passphrase list or a user-supplied wordlist, and run `zsteg` on PNG files.
- With Pillow installed, extract the least-significant-bit (LSB) planes of PNG images into separate images.
- With Pillow, `pyzbar`, and the system ZBar library installed, attempt QR-code and barcode decoding.

### Comparing two images

When exactly two PNG/JPG/JPEG image targets are supplied, IMAGE SOLVER also:

- Compares the files with `cmp` and `diff` when those utilities are available.
- Creates an amplified pixel-difference image and a cropped image of the differing region when Pillow is installed.
- Compares only the overlapping top-left region if the two images have different dimensions.

### Directory and disk-image triage

For a directory or a file supplied as a container target, the script can:

- Search for a defined list of filenames and extensions, including selected Android artifacts, databases, archives, keys, and configuration files.
- Attempt to mount a raw image read-only using loop mounting on Linux, trying several filesystem types.
- If direct mounting fails, display partition information with `fdisk` when available and try `binwalk` extraction.
- Inspect discovered SQLite databases: list tables, record schemas, and capture up to 50 rows per table.
- Deep-scan up to a configurable number of PNG/JPG/JPEG images found inside the directory or mounted image.

The artifact search is based on filenames and patterns defined in the source code. It does not guarantee discovery of renamed, encrypted, unsupported, or otherwise unrecognized files. During a container scan, discovered ZIP files are passed to the ZIP extraction routine; discovered RAR and 7z files are not extracted by that path.

### Optional Android key-file analysis

The current script includes automatic offline analysis for recognized `gesture.key` and `password.key` artifacts found during a container scan. This behavior is enabled by default and can be disabled with `--no-pattern-crack`. It is intended only for authorized forensic or CTF datasets. Do not use it to bypass access controls on someone else's device.

## 3. Requirements

- Python 3.8 or newer is recommended.
- Linux (Kali Linux is the recommended environment) provides the broadest compatibility.
- Pillow enables pixel-difference generation and PNG LSB extraction.
- `pyzbar` plus the native ZBar library enables QR/barcode decoding.
- Other features depend on the relevant external command-line utilities being installed and available in `PATH`.

The script checks for external tools at startup. Missing tools are reported, and features that depend on them may be skipped. The exact available functionality therefore depends on the operating system and installed dependencies.

## 4. Installation

### Kali Linux / Debian-based Linux

Clone the repository:

```bash
git clone https://github.com/zerogambling-Q/IMAGE-SOLVER.git
cd IMAGE-SOLVER
```

Install the system utilities commonly used by the script:

```bash
sudo apt update
sudo apt install -y file exiftool xxd binwalk foremost steghide sqlite3 ruby-zsteg coreutils util-linux zbar-tools p7zip-full
```

Install the optional Python libraries. On Kali/Debian systems that protect the system Python environment, use a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install Pillow pyzbar
```

If your environment does not support the package name `p7zip-full`, install an available `7z` package for your distribution. `7z` is only needed for the optional RAR/7z extraction path.

### Windows

The script can be started from PowerShell or Command Prompt after installing Python and Git:

```powershell
git clone https://github.com/zerogambling-Q/IMAGE-SOLVER.git
cd IMAGE-SOLVER
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install Pillow pyzbar
```

Most external utilities used by the full workflow are not available by default on Windows. For the broadest feature set, run the project inside WSL with a Kali or Ubuntu distribution and follow the Linux instructions there. Native Windows use should be treated as limited: features that rely on missing Linux command-line utilities or Linux mounting may be skipped. QR/barcode decoding also requires the native ZBar library, not just the Python package.

### macOS

Install Python and the available command-line utilities using your preferred package manager. For example:

```bash
brew install exiftool binwalk foremost steghide sqlite zbar
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install Pillow pyzbar
```

Package availability and names can vary by Homebrew version. Some Linux-specific operations, especially raw disk-image mounting and parts of the artifact-search workflow, may not behave the same way on macOS. Use Kali Linux or Linux in a virtual machine for the most consistent results.

## 5. Basic Usage

Run the script with Python:

```bash
python3 image_solver.py <target>
```

Examples:

Analyze one image:

```bash
python3 image_solver.py challenge.png
```

Analyze two images and compare them:

```bash
python3 image_solver.py original.png modified.png
```

Scan an already-extracted directory:

```bash
python3 image_solver.py ./extracted_data
```

Analyze a raw disk-image file on Linux (mounting normally requires root privileges):

```bash
sudo python3 image_solver.py evidence.img --mount-name evidence_mount
```

Choose a custom output directory:

```bash
python3 image_solver.py challenge.jpg --output-dir ./analysis_output
```

Use `--help` to display the options supported by the installed version:

```bash
python3 image_solver.py --help
```

### Permissions

Root privileges are normally needed for the script's automatic loop-mount attempt on Linux. Image-file analysis and scanning an already-accessible directory can usually be run as a regular user. Run with the minimum permissions necessary and avoid running untrusted files or tools with elevated privileges.

## 6. Command-Line Options

| Argument | Description | Default |
| --- | --- | --- |
| `targets` | One or more target paths. PNG/JPG/JPEG files are treated as image targets; directories and other files are treated as container targets. | Required |
| `-m`, `--mount-name NAME` | Name of the mount-point directory created under `/mnt/` for a file container target. | `<filename>_mnt` |
| `-o`, `--output-dir DIR` | Directory for the report and extracted artifacts. | `./image_solver_output_<timestamp>/` |
| `--wordlist FILE` | Read passphrases from a text file for the steghide and ZIP checks. Supplying this replaces the built-in passphrase list. | Built-in list |
| `--max-tries N` | Maximum number of passphrases attempted by the steghide routine. | `2000` |
| `--no-mount` | Skip the automatic mount attempt for a file container target. The script then scans the created mount-point directory; it does not automatically mount or extract the image. | Off |
| `--keep` | Leave a successfully mounted filesystem image mounted after the run. | Off |
| `--no-visual-diff` | Skip the Pillow-based pixel comparison of two image targets. | Off |
| `--no-lsb` | Skip PNG LSB bit-plane extraction. | Off |
| `--no-qr` | Skip QR/barcode decoding. | Off |
| `--no-pattern-crack` | Disable the script's automatic offline Android pattern/PIN analysis for recognized key files. | Off |
| `--pattern-timeout N` | Time budget, in seconds, used by the Android key-file analysis routines. | `60` |
| `--pin-max-length N` | Maximum digit count considered by the Android PIN analysis routine. | `6` |
| `--no-deep-scan` | Do not recursively analyze PNG/JPG/JPEG files found inside a container. | Off |
| `--max-images-in-container N` | Maximum number of images deep-scanned inside each container. | `5` |

**Implementation note:** In the current source code, `--max-tries` limits the steghide passphrase loop. The ZIP extraction routine iterates through the selected passphrase list without applying that limit, despite the argument's help text mentioning ZIP. The `--wordlist` option replaces (rather than appends to) the built-in list. These details may change in later releases.

## 7. Workflows and Examples

### A. Analyze one image

```bash
python3 image_solver.py challenge.png
```

The script attempts the available image-analysis steps described in [Image analysis](#image-analysis), including metadata and string inspection, embedded-data extraction, steghide/zsteg checks, and optional LSB/QR analysis. The exact steps depend on installed tools and Python libraries.

### B. Compare two images

```bash
python3 image_solver.py original.png modified.png
```

Each image is analyzed individually. Because exactly two image targets were supplied, the script also performs byte-level comparisons and, if Pillow is installed, creates visual-difference output files.

### C. Scan an extracted directory

```bash
python3 image_solver.py ./extracted_data
```

The script searches the directory for known artifact names and file patterns, inspects matching SQLite databases, attempts extraction for discovered ZIP files, analyzes recognized Android key files (unless disabled), and deep-scans up to five PNG/JPG/JPEG files by default. RAR and 7z files found by the directory artifact search are identified but are not extracted by that container-processing path. Use `--max-images-in-container` to change the image limit or `--no-deep-scan` to disable that step.

### D. Analyze a raw disk image on Linux

```bash
sudo python3 image_solver.py evidence.img --mount-name evidence_mount
```

The script creates `/mnt/evidence_mount` and attempts read-only loop mounting using several filesystem types. If the direct mount attempts fail, it may report partition information and invoke `binwalk` extraction when available. A successful mount is unmounted at the end unless `--keep` is specified.

If the image contains a partition table and cannot be mounted directly, the script may not automatically mount the individual partition. Review the report and use an appropriate forensic workflow to inspect the image safely.

### E. Choose a wordlist for steghide / ZIP checks

```bash
python3 image_solver.py challenge.jpg --wordlist ./authorized-ctf-wordlist.txt --max-tries 500
```

The supplied file is read as a list of passphrases, one per line. In the current implementation, it replaces the built-in passphrase list. `--max-tries` caps the steghide attempts; it does not currently cap the ZIP passphrase loop.

## 8. Output Files

By default, each run creates a directory similar to:

```text
image_solver_output_20261230_153000/
├── report.txt
├── binwalk_<image-name>/
├── foremost_<image-name>/
├── trailing_<image-name>.bin
├── carved_<archive-type>_<image-name>.<archive-type>
├── zip_extracted_<archive-name>/
├── lsb_R_<image-name>.png
├── lsb_G_<image-name>.png
├── lsb_B_<image-name>.png
├── lsb_combined_<image-name>.png
├── visual_diff_amplified.png
└── visual_diff_cropped.png
```

Not every run produces every item. Files and directories are created only when the corresponding feature finds or generates something.

- `report.txt` contains the run log, captured command output, warnings, and summary of important findings.
- `binwalk_*` and `foremost_*` contain extraction results from those utilities.
- `trailing_*` contains bytes detected after a recognized PNG/JPEG end marker.
- `carved_*` contains data carved from a detected embedded archive signature.
- `lsb_*` images are generated from PNG color-channel LSB planes when Pillow is available.
- `visual_diff_*` images are generated when exactly two image targets are supplied and Pillow is available.

Important terminal findings are prefixed with `[*]` and printed in blue. The script repeats these in the `SUMMARY OF FINDINGS` section and records them in `report.txt`.

## 9. Troubleshooting

| Problem | What to check |
| --- | --- |
| `python3` or `pip` is not recognized | Install Python 3 and ensure it is available in `PATH`. On Windows, try `py` instead of `python3`. |
| A utility is reported as `MISSING` | Install the relevant system package and confirm the executable is available in `PATH`. The dependent feature may be skipped until it is installed. |
| Pillow is missing | Activate the intended virtual environment and run `python -m pip install Pillow`. |
| QR/barcode decoding is skipped or fails | Install `pyzbar` and the native ZBar library, then verify that both are visible to the runtime. |
| An image cannot be opened for LSB or visual-diff processing | Confirm that it is a valid image and that Pillow supports its format. LSB extraction is implemented for PNG targets only. |
| A disk image does not mount | Confirm that you are on Linux and have the required permissions. Check the filesystem and partition layout; the script's direct mount attempts may not handle every partitioned image. |
| The report contains no matching artifacts | The search uses predefined names and extensions. Manually inspect the directory for renamed or unsupported files. |
| No visual-difference images appear | Confirm that exactly two image targets were supplied and Pillow is installed. Identical images produce no diff images. |
| An embedded archive is detected but not extracted | Check whether the archive is valid and whether the required extractor is installed. AES-encrypted ZIP files are not handled by the built-in Python ZIP password routine. |

## 10. Safety and Legal Notice

IMAGE SOLVER may read metadata, extract embedded content, inspect databases, and process forensic artifacts. Only use it on data you are authorized to examine. Preserve original evidence, work on copies where practical, and document the commands and environment used during an investigation.

The tool is provided as-is. Findings can be incomplete or incorrect, and users are responsible for validating results and complying with applicable laws, CTF rules, privacy requirements, and authorization boundaries.

## License

This project is distributed under the MIT License. See [`LICENSE`](LICENSE) for the full text.

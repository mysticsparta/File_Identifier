#!/usr/bin/env python3
"""
File Identifier Tool
====================
Forensic file analysis using magic numbers, metadata, hashing, and entropy.

Author  : MysticSparta
Version : 2.0.0
"""

import json
import os
import hashlib
import math
import platform
from datetime import datetime
from collections import Counter


# ─────────────────────────────────────────────
# SIGNATURE DATABASE HELPERS
# ─────────────────────────────────────────────

def parse_offset(value):
    try:
        return int(value)
    except (ValueError, TypeError):
        return 0


def load_signature_db(json_path="file_sigs.json"):
    try:
        with open(json_path, "r") as f:
            data = json.load(f)
        return data["filesigs"]
    except FileNotFoundError:
        print("[-] Error: Signature database 'file_sigs.json' not found.")
        return None
    except KeyError:
        print("[-] Error: Unexpected JSON structure — 'filesigs' key missing.")
        return None


# ─────────────────────────────────────────────
# MODULE 1 - MAGIC NUMBER IDENTIFICATION
# ─────────────────────────────────────────────

def read_magic_bytes(filepath, num_bytes=32):

    try:
        with open(filepath, "rb") as f:
            raw_bytes = f.read(num_bytes)
        return raw_bytes.hex().upper()
    except FileNotFoundError:
        print(f"[-] Error: File '{filepath}' not found.")
        return None
    except PermissionError:
        print(f"[-] Error: Permission denied for '{filepath}'.")
        return None


def identify_file(filepath, signatures):

    magic_hex = read_magic_bytes(filepath)
    if not magic_hex:
        return None

    # splitext("photo.png") → ("photo", ".png") → [1] → ".png" → strip dot → "PNG"
    file_ext = os.path.splitext(filepath)[1].replace(".", "").upper()

    matches = []

    for sig in signatures:
        # DB stores hex as "89 50 4E 47" — strip spaces for comparison
        sig_hex = sig.get("Header (hex)", "").replace(" ", "").upper()
        offset = parse_offset(sig.get("Header offset"))

        if not sig_hex:
            continue

        # 1 byte = 2 hex chars, so multiply offset by 2 to slice the string
        sliced = magic_hex[offset * 2:]

        if sliced.startswith(sig_hex):
            matches.append(sig)

    # ── Plain text fallback ───────────────────────────────
    # Plain text has no magic bytes by design.
    # If no DB match found, sample 512 bytes and check for printable ASCII.
    # Valid printable bytes: tab (0x09), newline (0x0A), CR (0x0D), space–tilde (0x20–0x7E)
    if not matches:
        try:
            with open(filepath, "rb") as f:
                sample = f.read(512)
            is_text = all(
                b in (0x09, 0x0A, 0x0D) or 0x20 <= b <= 0x7E
                for b in sample
            )
            if is_text:
                matches.append({
                    "File description": "Plain ASCII Text (no magic bytes)",
                    "File extension": "TXT",
                    "FileClass": "Text",
                    "Header (hex)": "N/A — plain text files have no universal magic signature",
                })
        except (FileNotFoundError, PermissionError):
            pass
    # ─────────────────────────────────────────────────────

    return file_ext, magic_hex, matches


# ─────────────────────────────────────────────
# MODULE 2 - METADATA
# ─────────────────────────────────────────────

def get_metadata(filepath):

    try:
        stat = os.stat(filepath)
        size = stat.st_size
        mtime = datetime.fromtimestamp(stat.st_mtime)
        ctime = datetime.fromtimestamp(stat.st_ctime)

        # Label ctime correctly per platform
        ctime_label = "Created" if platform.system() == "Windows" else "Changed"

        return {
            "size_bytes": size,
            "size_readable": format_size(size),
            "modified_time": mtime.strftime("%d-%m-%Y %H:%M:%S"),
            "ctime_label": ctime_label,
            "ctime_value": ctime.strftime("%d-%m-%Y %H:%M:%S"),
        }
    except FileNotFoundError:
        print(f"[-] Error: File '{filepath}' not found.")
        return None
    except PermissionError:
        print(f"[-] Error: Permission denied for '{filepath}'.")
        return None


def format_size(size_bytes):

    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 ** 2:
        return f"{size_bytes / 1024:.2f} KB"
    elif size_bytes < 1024 ** 3:
        return f"{size_bytes / (1024 ** 2):.2f} MB"
    else:
        return f"{size_bytes / (1024 ** 3):.2f} GB"


# ─────────────────────────────────────────────
# MODULE 3 - HASHING
# ─────────────────────────────────────────────

def get_hashes(filepath):

    md5_hash = hashlib.md5()
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while chunk := f.read(8192):
                md5_hash.update(chunk)
                sha256_hash.update(chunk)
        return md5_hash.hexdigest().upper(), sha256_hash.hexdigest().upper()
    except FileNotFoundError:
        print("[-] File not found.")
        return None, None
    except PermissionError:
        print(f"[-] Error: Permission denied for '{filepath}'.")
        return None, None


# ─────────────────────────────────────────────
# MODULE 4 - ENTROPY
# ─────────────────────────────────────────────

def get_entropy(filepath):

    try:
        with open(filepath, "rb") as f:
            data = f.read()

        if len(data) == 0:
            return 0.0, "EMPTY"

        total_bytes = len(data)

        # Counter counts all 256 possible byte values in a single pass
        byte_counts = Counter(data)

        entropy = 0.0
        for count in byte_counts.values():
            p = count / total_bytes
            entropy -= p * math.log2(p)

        entropy = round(entropy, 4)

        if entropy < 2.0:
            label = "LOW"
        elif entropy < 6.0:
            label = "NORMAL"
        elif entropy < 7.2:
            label = "HIGH"
        else:
            label = "VERY HIGH"

        return entropy, label

    except FileNotFoundError:
        print("[-] File not found.")
        return None, None
    except PermissionError:
        print(f"[-] Error: Permission denied for '{filepath}'.")
        return None, None


# ─────────────────────────────────────────────
# TABLE DISPLAY HELPERS
# ─────────────────────────────────────────────

def print_table(headers, rows, col_widths=None):

    num_cols = len(headers)

    # Always derive widths from actual content
    col_widths = [
        max(
            len(str(headers[i])),
            max((len(str(row[i])) for row in rows), default=0)
        )
        for i in range(num_cols)
    ]

    def fmt_row(row):
        return "  | " + " | ".join(str(row[i]).ljust(col_widths[i]) for i in range(num_cols)) + " |"

    sep = "  +" + "+".join("-" * (w + 2) for w in col_widths) + "+"

    print(sep)
    print(fmt_row(headers))
    print(sep)
    for row in rows:
        print(fmt_row(row))
    print(sep)


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def main():

    print("=" * 60)
    print("        MysticSparta - File Identifier v2.0")
    print(f"        Platform : {platform.system()} {platform.release()}")
    print("=" * 60)

    filepath = input("\n[?] Enter filename or full path: ").strip()

    signatures = load_signature_db()
    if not signatures:
        return

    print(f"\n{'=' * 60}")
    print(f"  FILE : {os.path.abspath(filepath)}")
    print(f"{'=' * 60}")

    # ── Collect all results ──────────────────────────────

    # Magic
    magic_result   = identify_file(filepath, signatures)
    # Metadata
    meta           = get_metadata(filepath)
    # Hashes
    md5, sha256    = get_hashes(filepath)
    # Entropy
    entropy, elabel = get_entropy(filepath)

    # ── SECTION 1: Magic Number ──────────────────────────
    print("\n[*] MAGIC NUMBER ANALYSIS")
    print("-" * 50)

    if magic_result:
        file_ext, magic_hex, matches = magic_result
        print(f"  Raw Bytes : {magic_hex}")
        print(f"  Extension : .{file_ext.lower() if file_ext else 'none'}")

        if matches:
            print(f"\n  Matches found: {len(matches)}\n")
            rows = []
            mismatch_flags = []
            for m in matches:
                db_ext = m.get("File extension", "").upper()
                mismatch = (
                    bool(file_ext) and bool(db_ext)
                    and file_ext not in db_ext
                    and m.get("FileClass") != "Text"  # skip mismatch flag for text fallback
                )
                mismatch_flags.append(mismatch)
                rows.append([
                    m.get("File description", "Unknown"),
                    db_ext,
                    m.get("FileClass", "Unknown"),
                    m.get("Header (hex)", "Unknown")[:30],
                    "MISMATCH " if mismatch else "MATCH ",
                ])

            print_table(
                ["Description", "Extension", "Class", "Header (Hex)", "Ext Status"],
                rows,
                col_widths=[38, 14, 10, 32, 12]
            )

            for i, mismatch in enumerate(mismatch_flags):
                if mismatch:
                    m = matches[i]
                    db_ext = m.get("File extension", "").upper()
                    print(f"\n  [!!!] MISMATCH DETECTED")
                    print(f"        File claims : .{file_ext.lower()}")
                    print(f"        Magic says  : {db_ext}")
        else:
            print("  [-] No signature match found in database.")

    # ── SECTION 2: Metadata ──────────────────────────────
    print("\n[*] METADATA")
    print("-" * 50)

    if meta:
        print_table(
            ["Property", "Value"],
            [
                ["File Size",              f"{meta['size_readable']} ({meta['size_bytes']} bytes)"],
                ["Modified Time",          meta["modified_time"]],
                [meta["ctime_label"] + " Time", meta["ctime_value"]],
                ["Platform",              f"{platform.system()} (ctime = {meta['ctime_label'].lower()} time)"],
            ],
            col_widths=[20, 52]
        )

    # ── SECTION 3: Hashes ────────────────────────────────
    print("\n[*] FILE HASHES")
    print("-" * 50)

    if md5:
        print_table(
            ["Algorithm", "Hash"],
            [
                ["MD5",    md5],
                ["SHA-256", sha256],
            ],
            col_widths=[10, 66]
        )

    # ── SECTION 4: Entropy ───────────────────────────────
    print("\n[*] ENTROPY ANALYSIS")
    print("-" * 50)

    if entropy is not None:
        # Entropy interpretation guide
        guide = [
            ["0.0 – 2.0", "LOW",       "Plain text, highly repetitive data"],
            ["2.0 – 6.0", "NORMAL",    "Typical executables or documents"],
            ["6.0 – 7.2", "HIGH",      "Likely compressed (ZIP, PNG, GZIP, etc.)"],
            ["7.2 – 8.0", "VERY HIGH", "Highly random data (encrypted, compressed images, etc.)"],
        ]
        print_table(
            ["Range", "Level", "Typical Meaning"],
            guide,
            col_widths=[10, 10, 48]
        )

        # Highlight the result
        print(f"\n  Result : {entropy} bits/byte  →  {elabel}")

        bar_len = int((entropy / 8.0) * 40)
        bar = "█" * bar_len + "░" * (40 - bar_len)
        print(f"  Scale  : [{bar}] {entropy}/8.0")

    print(f"\n{'=' * 60}\n")


if __name__ == "__main__":
    main()
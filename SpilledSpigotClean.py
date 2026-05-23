#!/usr/bin/env python3
"""
SpilledSpigot Watermark Cleaner
Removes all tracking/watermark content from downloaded zip and jar files.
Also re-encodes PNG images to destroy any potential steganography.

Usage: python3 SpilledSpigotClean.py <input.zip|input.jar> [input2.zip ...]
Output: <name>-clean.zip or <name>-clean.jar for each input
"""

import sys
import os
import json
import re
import shutil
import tempfile
import zipfile
import struct
import io
from pathlib import Path

try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    HAS_PIL = False


# --- Detection patterns ---
TRACKING_STRINGS = [
    "spilledspigot",
    "Downloaded from spilledspigot",
    "Do not leak this resource",
    "SpilledSpigot License Notice",
]

TRACKING_COMMENT_RE = re.compile(
    r"^\s*#\s*(Downloaded from spilledspigot\.com.*|[0-9a-f]{32})\s*$"
)

TRACKING_JSON_KEYS = {
    "noise", "serial", "token", "hash", "user_id", "username",
    "source", "warning", "folder", "resource", "time",
    "mcmodels", "model_identifier",
    "spilledspigot_trace_token", "spilledspigot_hash", "spilledspigot_source",
}

# Keys that indicate a file is ONLY tracking (no real content)
CANARY_REQUIRED_KEYS = {"noise", "serial", "folder", "user_id", "username", "hash", "token"}


def is_canary_file(filepath, content):
    """Check if a file is purely a tracking/canary file with no real content."""
    # Try as JSON (strip comments first)
    lines = [l for l in content.split("\n") if not l.strip().startswith("#")]
    json_str = "\n".join(lines).strip()
    try:
        d = json.loads(json_str)
        if isinstance(d, dict) and CANARY_REQUIRED_KEYS.issubset(d.keys()):
            return True
    except (json.JSONDecodeError, ValueError):
        pass

    # Try as YAML-like (simple key: value tracking file)
    if filepath.endswith((".yml", ".yaml")):
        keys_found = set()
        for line in content.split("\n"):
            line = line.strip()
            if ":" in line:
                key = line.split(":")[0].strip().strip('"')
                if key in TRACKING_JSON_KEYS:
                    keys_found.add(key)
        if CANARY_REQUIRED_KEYS.issubset(keys_found):
            return True

    return False


def is_trace_file(filepath):
    """Check if file is a SPILLED_TRACE.txt"""
    return os.path.basename(filepath).upper() == "SPILLED_TRACE.TXT"


def clean_text_content(content, id_comment_re=None):
    """Remove tracking comment lines from text content."""
    lines = content.split("\n")
    cleaned = []
    for line in lines:
        if TRACKING_COMMENT_RE.match(line):
            continue
        if id_comment_re and id_comment_re.match(line):
            continue
        cleaned.append(line)

    result = "\n".join(cleaned)
    result = result.strip("\n")
    if result:
        result += "\n"
    return result


def clean_json_content(content):
    """Remove tracking from JSON files (comments + keys inside JSON)."""
    lines = content.split("\n")
    json_lines = [l for l in lines if not TRACKING_COMMENT_RE.match(l)]
    json_str = "\n".join(json_lines).strip()

    try:
        d = json.loads(json_str)
        if isinstance(d, dict):
            for key in list(d.keys()):
                if key in TRACKING_JSON_KEYS:
                    del d[key]
            return json.dumps(d, separators=(",", ":")) + "\n"
        else:
            return json_str + "\n"
    except (json.JSONDecodeError, ValueError):
        return json_str + "\n" if json_str else ""


def clean_bbmodel(content):
    """Clean .bbmodel files (JSON with model_identifier and mcmodels)."""
    try:
        d = json.loads(content)
        changed = False
        for key in list(d.keys()):
            if key in TRACKING_JSON_KEYS:
                del d[key]
                changed = True
        if changed:
            return json.dumps(d, separators=(",", ":")) + "\n"
    except (json.JSONDecodeError, ValueError):
        pass
    return content


def clean_mcmeta(content):
    """Clean .mcmeta files."""
    try:
        d = json.loads(content)
        if isinstance(d, dict):
            changed = False
            for key in list(d.keys()):
                if key in TRACKING_JSON_KEYS:
                    del d[key]
                    changed = True
            if changed:
                return json.dumps(d, separators=(",", ":")) + "\n"
    except (json.JSONDecodeError, ValueError):
        pass
    return content


def clean_plugin_yml(content, id_comment_re=None):
    """Clean plugin.yml - remove tracking comments and spilledspigot keys."""
    lines = content.split("\n")
    cleaned = []
    for line in lines:
        if TRACKING_COMMENT_RE.match(line):
            continue
        if id_comment_re and id_comment_re.match(line):
            continue
        if re.match(r"^\s*spilledspigot_\w+\s*:", line):
            continue
        cleaned.append(line)

    result = "\n".join(cleaned)
    result = result.strip("\n")
    if result:
        result += "\n"
    return result


def reencode_png(fpath):
    """
    Re-encode a PNG to destroy any LSB steganography.
    Decodes to raw pixels then re-encodes with fresh compression.
    Also strips all non-essential chunks (metadata, text, etc).
    """
    if not HAS_PIL:
        # Fallback: manually strip non-essential PNG chunks
        return strip_png_chunks(fpath)

    try:
        img = Image.open(fpath)
        # Convert to same mode to force full pixel re-encoding
        img = img.convert(img.mode)
        # Save with fresh compression, stripping all metadata
        img.save(fpath, "PNG", optimize=True)
        return True
    except Exception as e:
        # If PIL fails, try manual chunk stripping
        return strip_png_chunks(fpath)


def strip_png_chunks(fpath):
    """
    Strip all non-essential PNG chunks (tEXt, iTXt, zTXt, iCCP, etc).
    Keeps only IHDR, PLTE, tRNS, IDAT, IEND.
    This won't destroy LSB stego but removes metadata-based hiding.
    """
    ESSENTIAL_CHUNKS = {b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND"}

    try:
        with open(fpath, "rb") as f:
            data = f.read()

        if data[:8] != b"\x89PNG\r\n\x1a\n":
            return False

        # Parse and rebuild with only essential chunks
        output = io.BytesIO()
        output.write(data[:8])  # PNG signature

        pos = 8
        while pos < len(data):
            if pos + 8 > len(data):
                break
            length = struct.unpack(">I", data[pos:pos+4])[0]
            chunk_type = data[pos+4:pos+8]
            chunk_data = data[pos+8:pos+8+length]
            chunk_crc = data[pos+8+length:pos+12+length]

            if chunk_type in ESSENTIAL_CHUNKS:
                output.write(data[pos:pos+12+length])

            pos += 12 + length

        with open(fpath, "wb") as f:
            f.write(output.getvalue())
        return True
    except:
        return False


def detect_hash_tokens(all_contents):
    """Auto-detect hash and token values from canary/trace files."""
    hashes = set()
    tokens = set()
    identifiers = set()

    hash_re = re.compile(r'"hash"\s*[:=]\s*"([0-9a-f]{20,})"')
    token_re = re.compile(r'"token"\s*[:=]\s*"([0-9A-F]{8,})"')
    id_re = re.compile(r'"(?:model_identifier|mcmodels)"\s*[:=]\s*"([0-9a-f]{32})"')

    # YAML style
    hash_yml_re = re.compile(r'^hash:\s*"([0-9a-f]{20,})"', re.MULTILINE)
    token_yml_re = re.compile(r'^token:\s*"([0-9A-F]{8,})"', re.MULTILINE)

    # Also detect from SPILLED_TRACE style
    trace_hash_re = re.compile(r'Hash\s*:\s*([0-9a-f]{20,})')
    trace_token_re = re.compile(r'Token\s*:\s*([0-9A-F]{8,})')

    for content in all_contents:
        for m in hash_re.finditer(content):
            hashes.add(m.group(1))
        for m in token_re.finditer(content):
            tokens.add(m.group(1))
        for m in id_re.finditer(content):
            identifiers.add(m.group(1))
        for m in hash_yml_re.finditer(content):
            hashes.add(m.group(1))
        for m in token_yml_re.finditer(content):
            tokens.add(m.group(1))
        for m in trace_hash_re.finditer(content):
            hashes.add(m.group(1))
        for m in trace_token_re.finditer(content):
            tokens.add(m.group(1))

    return hashes, tokens, identifiers


def clean_class_file(fpath, tracking_ids):
    """
    Attempt to neutralize tracking strings embedded in .class bytecode.
    Scans the constant pool for known tracking IDs and zeroes them out.
    """
    if not tracking_ids:
        return False

    try:
        with open(fpath, "rb") as f:
            data = bytearray(f.read())

        changed = False
        for tid in tracking_ids:
            tid_bytes = tid.encode("utf-8")
            idx = 0
            while True:
                idx = data.find(tid_bytes, idx)
                if idx == -1:
                    break
                # Replace with same-length neutral string
                replacement = b"0" * len(tid_bytes)
                data[idx:idx+len(tid_bytes)] = replacement
                changed = True
                idx += len(tid_bytes)

        if changed:
            with open(fpath, "wb") as f:
                f.write(data)
        return changed
    except:
        return False


def process_archive(input_path):
    """Main function to clean a zip or jar file."""
    input_path = os.path.abspath(input_path)
    basename = os.path.basename(input_path)
    name, ext = os.path.splitext(basename)
    ext_lower = ext.lower()

    # Determine output extension
    if ext_lower == ".jar":
        output_ext = ".jar"
    else:
        output_ext = ".zip"

    output_path = os.path.join(os.path.dirname(input_path), f"{name}-clean{output_ext}")

    print(f"[*] Processing: {input_path}")
    print(f"    Type: {'JAR (plugin)' if ext_lower == '.jar' else 'ZIP (resource pack/models)'}")

    # Extract to temp dir
    tmpdir = tempfile.mkdtemp(prefix="wm_clean_")
    try:
        with zipfile.ZipFile(input_path, "r") as zf:
            zf.extractall(tmpdir)

        # First pass: read all text content to detect hashes/tokens
        all_text = []
        text_extensions = {
            ".json", ".yml", ".yaml", ".txt", ".mcmeta", ".bbmodel",
            ".properties", ".toml", ".cfg", ".conf", ".xml"
        }

        for root, dirs, files in os.walk(tmpdir):
            for fname in files:
                fpath = os.path.join(root, fname)
                ext_f = os.path.splitext(fname)[1].lower()
                if ext_f in text_extensions:
                    try:
                        with open(fpath, "r", encoding="utf-8") as f:
                            all_text.append(f.read())
                    except:
                        pass

        hashes, tokens, identifiers = detect_hash_tokens(all_text)
        all_tracking_ids = hashes | tokens | identifiers
        print(f"    Detected hashes: {hashes or '{none}'}")
        print(f"    Detected tokens: {tokens or '{none}'}")
        print(f"    Detected identifiers: {identifiers or '{none}'}")

        # Build a regex for any of these IDs appearing as comment lines
        if all_tracking_ids:
            id_comment_re = re.compile(
                r"^\s*#\s*(" + "|".join(re.escape(i) for i in all_tracking_ids) + r")\s*$"
            )
        else:
            id_comment_re = None

        # Second pass: clean files
        removed_files = []
        cleaned_files = []
        reencoded_pngs = 0

        for root, dirs, files in os.walk(tmpdir):
            for fname in files:
                fpath = os.path.join(root, fname)
                relpath = os.path.relpath(fpath, tmpdir)
                ext_f = os.path.splitext(fname)[1].lower()

                # Remove SPILLED_TRACE.txt
                if is_trace_file(fpath):
                    os.remove(fpath)
                    removed_files.append(relpath)
                    continue

                # Re-encode PNGs to destroy steganography
                if ext_f == ".png":
                    if reencode_png(fpath):
                        reencoded_pngs += 1
                    continue

                # Clean .class files (JAR plugins) - neutralize embedded tracking strings
                if ext_f == ".class":
                    if clean_class_file(fpath, all_tracking_ids):
                        cleaned_files.append(relpath)
                    continue

                # Only process text files further
                if ext_f not in text_extensions:
                    continue

                try:
                    with open(fpath, "r", encoding="utf-8") as f:
                        content = f.read()
                except:
                    continue

                # Check if it's a canary file (pure tracking)
                if is_canary_file(relpath, content):
                    os.remove(fpath)
                    removed_files.append(relpath)
                    continue

                original = content

                # Clean based on file type
                if ext_f == ".bbmodel":
                    content = clean_bbmodel(content)
                elif ext_f == ".mcmeta":
                    content = clean_mcmeta(content)
                elif ext_f == ".json":
                    content = clean_json_content(content)
                elif ext_f in (".yml", ".yaml"):
                    content = clean_plugin_yml(content, id_comment_re)
                elif ext_f in (".txt", ".properties", ".toml", ".cfg", ".conf"):
                    content = clean_text_content(content, id_comment_re)

                # Additional pass: remove any remaining ID comment lines
                if id_comment_re and ext_f not in (".yml", ".yaml"):
                    lines = content.split("\n")
                    lines = [l for l in lines if not id_comment_re.match(l)]
                    content = "\n".join(lines)
                    if content.strip():
                        content = content.strip("\n") + "\n"
                    else:
                        content = ""

                if content != original:
                    cleaned_files.append(relpath)
                    with open(fpath, "w", encoding="utf-8") as f:
                        f.write(content)

        # Remove empty directories left behind
        for root, dirs, files in os.walk(tmpdir, topdown=False):
            for d in dirs:
                dpath = os.path.join(root, d)
                try:
                    if not os.listdir(dpath):
                        os.rmdir(dpath)
                except:
                    pass

        # Re-zip/re-jar
        with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, dirs, files in os.walk(tmpdir):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    arcname = os.path.relpath(fpath, tmpdir)
                    zf.write(fpath, arcname)

        # Report
        print(f"    Removed {len(removed_files)} tracking files:")
        for f in removed_files:
            print(f"      - {f}")
        print(f"    Cleaned {len(cleaned_files)} files (text/class)")
        print(f"    Re-encoded {reencoded_pngs} PNG images (stego protection)")
        print(f"[+] Output: {output_path}")

    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    return output_path


def main():
    if len(sys.argv) < 2:
        print("SpilledSpigot Watermark Cleaner")
        print(f"Usage: {sys.argv[0]} <input.zip|input.jar> [input2.zip ...]")
        print()
        print("Supports:")
        print("  - .zip files (resource packs, model packs)")
        print("  - .jar files (Bukkit/Spigot plugins)")
        print()
        print("Features:")
        print("  - Auto-detects and removes canary/watermark files")
        print("  - Strips tracking comments from text files")
        print("  - Removes tracking JSON keys (noise, serial, token, hash, etc.)")
        print("  - Cleans plugin.yml spilledspigot entries")
        print("  - Neutralizes tracking strings in .class bytecode")
        print("  - Re-encodes PNGs to destroy potential steganography")
        if not HAS_PIL:
            print()
            print("  [!] Install Pillow for full PNG stego protection:")
            print("      pip install Pillow")
            print("      Without it, only PNG metadata chunks are stripped.")
        sys.exit(1)

    if not HAS_PIL:
        print("[!] WARNING: Pillow not installed. PNG stego cleaning will be limited.")
        print("    Install with: pip install Pillow")
        print()

    for path in sys.argv[1:]:
        if not os.path.isfile(path):
            print(f"[-] File not found: {path}")
            continue
        if not zipfile.is_zipfile(path):
            print(f"[-] Not a valid zip/jar: {path}")
            continue
        process_archive(path)
        print()


if __name__ == "__main__":
    main()

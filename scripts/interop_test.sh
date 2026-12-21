#!/usr/bin/env bash
set -euo pipefail

ZIPR="${1:-./target/release/zipr}"
if [[ ! -x "$ZIPR" ]]; then
  echo "error: zipr binary not found or not executable: $ZIPR" >&2
  exit 1
fi
ZIPR="$(cd "$(dirname "$ZIPR")" && pwd)/$(basename "$ZIPR")"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "=== zipR End-to-End Real-Tool Interop Suite ==="
echo "Binary: $ZIPR"

# Build a realistic fixture tree: nested dirs, empty dir, spaces, Unicode, executable bit, mtime, binary & text.
SRC="$TMP/src"
mkdir -p "$SRC/top/sub dir" "$SRC/top/empty_dir"
printf 'hello zipR world\n' > "$SRC/top/hello.txt"
printf 'unicode café 日本語 🚀\n' > "$SRC/top/sub dir/café 日本語.txt"
printf '#!/bin/sh\necho ok\n' > "$SRC/top/run.sh"
chmod 755 "$SRC/top/run.sh"
touch -d '2023-05-01T12:00:00Z' "$SRC/top/hello.txt"
python3 - "$SRC/top/data.bin" <<'PY'
import sys
with open(sys.argv[1], "wb") as f:
    f.write((b"0123456789ABCDEF" * 4096) + bytes(range(256)) * 64)
PY
# Also add a duplicate-friendly compressible file for --level checks.
python3 - "$SRC/top/repeat.txt" <<'PY'
import sys
with open(sys.argv[1], "wb") as f:
    f.write(b"the quick brown fox jumps over the lazy dog\n" * 4000)
PY

assert_tree_file() {
  local base="$1" rel="$2" expected_from="$3"
  if [[ ! -f "$base/$rel" ]]; then
    echo "FAIL: missing $base/$rel" >&2
    exit 1
  fi
  cmp -s "$expected_from" "$base/$rel" || {
    echo "FAIL: content mismatch for $base/$rel" >&2
    exit 1
  }
}

# 1. ZIP interop (both directions)
echo "[1/9] zip / unzip interop"
(cd "$SRC" && zip -qr "$TMP/sys.zip" top)
"$ZIPR" verify "$TMP/sys.zip"
"$ZIPR" extract "$TMP/sys.zip" -o "$TMP/out_sys_zip" --conflict overwrite
assert_tree_file "$TMP/out_sys_zip" "top/hello.txt" "$SRC/top/hello.txt"
assert_tree_file "$TMP/out_sys_zip" "top/sub dir/café 日本語.txt" "$SRC/top/sub dir/café 日本語.txt"
assert_tree_file "$TMP/out_sys_zip" "top/data.bin" "$SRC/top/data.bin"
test -d "$TMP/out_sys_zip/top/empty_dir"

"$ZIPR" pack "$SRC" "$TMP/zipr_l1.zip" --format zip --level 1
"$ZIPR" pack "$SRC" "$TMP/zipr_l9.zip" --format zip --level 9
S1="$(wc -c < "$TMP/zipr_l1.zip")"
S9="$(wc -c < "$TMP/zipr_l9.zip")"
test "$S9" -le "$S1" || { echo "FAIL: zip -9 ($S9) > zip -1 ($S1)" >&2; exit 1; }
unzip -tq "$TMP/zipr_l9.zip" >/dev/null
"$ZIPR" verify "$TMP/zipr_l9.zip"

# 2. Compound TAR interop (.tar.gz, .tar.xz, .tar.zst, .tar.bz2)
echo "[2/9] tar + gzip/xz/zstd/bzip2 interop & --strip-components"
tar -C "$SRC" -czf "$TMP/sys.tar.gz" top
tar -C "$SRC" -cJf "$TMP/sys.tar.xz" top
tar -C "$SRC" -cjf "$TMP/sys.tar.bz2" top
tar -C "$SRC" --zstd -cf "$TMP/sys.tar.zst" top

for ext in tar.gz tar.xz tar.bz2 tar.zst; do
  "$ZIPR" verify "$TMP/sys.$ext"
  "$ZIPR" extract "$TMP/sys.$ext" -o "$TMP/out_sys_$ext" --strip-components 1
  assert_tree_file "$TMP/out_sys_$ext" "hello.txt" "$SRC/top/hello.txt"
  assert_tree_file "$TMP/out_sys_$ext" "sub dir/café 日本語.txt" "$SRC/top/sub dir/café 日本語.txt"
  assert_tree_file "$TMP/out_sys_$ext" "data.bin" "$SRC/top/data.bin"
  test -d "$TMP/out_sys_$ext/empty_dir"
  test ! -d "$TMP/out_sys_$ext/top"
done

# Pack with zipr -> extract with system tar
"$ZIPR" pack "$SRC" "$TMP/zipr.tar.gz" --format tar.gz --level 6
"$ZIPR" pack "$SRC" "$TMP/zipr.tar.xz" --format tar.xz --level 1
"$ZIPR" pack "$SRC" "$TMP/zipr.tar.bz2" --format tar.bz2 --level 6
"$ZIPR" pack "$SRC" "$TMP/zipr.tar.zst" --format tar.zst --level 3

tar -tzf "$TMP/zipr.tar.gz" >/dev/null
tar -tJf "$TMP/zipr.tar.xz" >/dev/null
tar -tjf "$TMP/zipr.tar.bz2" >/dev/null
tar --zstd -tf "$TMP/zipr.tar.zst" >/dev/null

# --no-unwrap-tar produces raw .tar
"$ZIPR" extract "$TMP/sys.tar.gz" -o "$TMP/out_raw_tar" --no-unwrap-tar
test -f "$TMP/out_raw_tar/sys.tar"

# 3. 7-Zip interop
echo "[3/9] 7z interop"
if command -v 7z >/dev/null 2>&1; then
  (cd "$SRC" && 7z a -bd "$TMP/sys.7z" top >/dev/null)
  "$ZIPR" verify "$TMP/sys.7z"
  "$ZIPR" extract "$TMP/sys.7z" -o "$TMP/out_sys_7z"
  assert_tree_file "$TMP/out_sys_7z" "top/hello.txt" "$SRC/top/hello.txt"
  assert_tree_file "$TMP/out_sys_7z" "top/data.bin" "$SRC/top/data.bin"

  "$ZIPR" pack "$SRC" "$TMP/zipr.7z" --format 7z
  7z t -bd "$TMP/zipr.7z" >/dev/null
  "$ZIPR" verify "$TMP/zipr.7z"
fi

# 4. RAR5 interop (if rar binary is installed)
echo "[4/9] rar interop (optional)"
if command -v rar >/dev/null 2>&1; then
  (cd "$SRC" && rar a -r -inul "$TMP/sys.rar" top)
  "$ZIPR" extract "$TMP/sys.rar" -o "$TMP/out_sys_rar"
  assert_tree_file "$TMP/out_sys_rar" "top/hello.txt" "$SRC/top/hello.txt"
  assert_tree_file "$TMP/out_sys_rar" "top/data.bin" "$SRC/top/data.bin"
fi

# 5. Encrypted .zipr with --password-stdin + wrong password rejection
echo "[5/9] encrypted .zipr (--password-stdin)"
printf 's3cr3t-pass!\n' | "$ZIPR" pack "$SRC" "$TMP/enc.zipr" --format zipr --password-stdin
printf 's3cr3t-pass!\n' | "$ZIPR" verify "$TMP/enc.zipr" --password-stdin
printf 's3cr3t-pass!\n' | "$ZIPR" extract "$TMP/enc.zipr" -o "$TMP/out_enc" --password-stdin
assert_tree_file "$TMP/out_enc" "top/hello.txt" "$SRC/top/hello.txt"
if printf 'wrong-pass\n' | "$ZIPR" verify "$TMP/enc.zipr" --password-stdin >/dev/null 2>&1; then
  echo "FAIL: wrong password must fail verify" >&2
  exit 1
fi

# 6. Entry filters & single-threaded low-end mode (--threads 1)
echo "[6/9] entry filter & --threads 1"
"$ZIPR" --threads 1 extract "$TMP/sys.zip" -o "$TMP/out_filter" "top/hello.txt"
assert_tree_file "$TMP/out_filter" "top/hello.txt" "$SRC/top/hello.txt"
test ! -f "$TMP/out_filter/top/data.bin"

# 7. Conflict policies: skip / overwrite / rename
echo "[7/9] conflict policies (skip/overwrite/rename)"
mkdir -p "$TMP/conf/top"
printf 'ORIGINAL\n' > "$TMP/conf/top/hello.txt"
"$ZIPR" extract "$TMP/sys.zip" -o "$TMP/conf" --conflict skip "top/hello.txt"
test "$(cat "$TMP/conf/top/hello.txt")" = "ORIGINAL"
"$ZIPR" extract "$TMP/sys.zip" -o "$TMP/conf" --conflict rename "top/hello.txt"
test "$(cat "$TMP/conf/top/hello.txt")" = "ORIGINAL"
test -f "$TMP/conf/top/hello (1).txt"
"$ZIPR" extract "$TMP/sys.zip" -o "$TMP/conf" --conflict overwrite "top/hello.txt"
cmp -s "$SRC/top/hello.txt" "$TMP/conf/top/hello.txt"

# 8. Corrupted/truncated archives fail gracefully (no panic)
echo "[8/9] corrupted & truncated archive rejection"
head -c 64 "$TMP/sys.tar.gz" > "$TMP/trunc.tar.gz"
if "$ZIPR" verify "$TMP/trunc.tar.gz" >/dev/null 2>&1; then
  echo "FAIL: truncated tar.gz must fail verify" >&2
  exit 1
fi
head -c 32 "$TMP/sys.zip" > "$TMP/trunc.zip"
if "$ZIPR" extract "$TMP/trunc.zip" -o "$TMP/out_trunc" >/dev/null 2>&1; then
  echo "FAIL: truncated zip must fail extract" >&2
  exit 1
fi

# 9. Path traversal rejection on crafted ZIP & TAR
echo "[9/9] path traversal rejection"
python3 - "$TMP/evil.zip" "$TMP/evil.tar" <<'PY'
import io, sys, tarfile, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as zf:
    zf.writestr("../escape.txt", "pwned")
with tarfile.open(sys.argv[2], "w") as tf:
    data = b"pwned"
    ti = tarfile.TarInfo("../escape.txt")
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))
PY
mkdir -p "$TMP/jail/sub"
if "$ZIPR" extract "$TMP/evil.zip" -o "$TMP/jail/sub" >/dev/null 2>&1; then
  echo "FAIL: evil.zip traversal must be rejected" >&2
  exit 1
fi
if "$ZIPR" extract "$TMP/evil.tar" -o "$TMP/jail/sub" >/dev/null 2>&1; then
  echo "FAIL: evil.tar traversal must be rejected" >&2
  exit 1
fi
test ! -f "$TMP/jail/escape.txt"

echo "=== ALL 9 INTEROP CHECKS PASSED ==="

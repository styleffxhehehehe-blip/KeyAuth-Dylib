#!/bin/bash
# ==============================================================================
# Script Build Dylib iOS & Patch Binary Chống Tắt Dylib
# ==============================================================================

set -e

DYLIB_NAME="KeyAuth.dylib"
SRC="KeyAuth.m"

echo "=== 1. Biên dịch KeyAuth.dylib cho iOS (arm64) ==="

# Nếu build trên macOS bằng Xcode Command Line Tools:
xcrun -sdk iphoneos clang -arch arm64 -shared \
    -isysroot $(xcrun --sdk iphoneos --show-sdk-path) \
    -miphoneos-version-min=14.0 \
    -framework Foundation \
    -framework UIKit \
    -fobjc-arc \
    -fvisibility=hidden \
    -O3 \
    -Wl,-exported_symbol,_KeyAuth_EnforceProtection \
    "$SRC" -o "$DYLIB_NAME"

echo "=== 2. Strip ký hiệu debug để chống Reverse Engineering ==="
strip -x "$DYLIB_NAME"
codesign --remove-signature "$DYLIB_NAME" 2>/dev/null || true

echo "=== Build thành công: $DYLIB_NAME ==="
echo ""
echo "=== 3. HƯỚNG DẪN INJECT VÀO GAME ĐỂ KHÔNG BỊ TẮT KHI KÝ ESIGN ==="
echo "Cách 1: Dùng optool nạp trực tiếp vào Mach-O game:"
echo "  optool install -c load -p @executable_path/$DYLIB_NAME -t Payload/MyGame.app/MyGame"
echo ""
echo "Cách 2: Buộc Game Binary phải phụ thuộc vào Symbol của Dylib (Chống xóa dylib):"
echo "  Chèn lệnh gọi _KeyAuth_EnforceProtection vào hàm main() hoặc UnityInitApplicationGraphics."
echo "  Khi đó, nếu ai dùng ESign tắt Dylib, Game sẽ BỊ CRASH NGAY LẬP TỨC khi mở app!"

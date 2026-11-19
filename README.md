# Hướng Dẫn Tự Động Hóa Build KeyAuth.dylib (iOS arm64)

Hệ thống dylib bảo vệ và quản lý Key cho iOS App/Game.
- **Server Backend**: `https://server.xzy.io.vn`
- **Admin Dashboard**: `https://server.xzy.io.vn/dashboard` (Mật khẩu: `admin8888`)

---

## Cách 1: Tự Động Build Trên GitHub Actions (Khuyên Dùng - Miễn Phí 100%)
Vì máy tính Windows không có sẵn bộ công cụ Xcode/macOS Clang để biên dịch file `.dylib` cho iOS, bạn có thể dùng **GitHub Actions** với máy ảo `macos-latest` để build tự động:

1. Tạo một repository mới trên GitHub (Private hoặc Public).
2. Tải toàn bộ thư mục này hoặc push các file lên repo:
   - `KeyAuth.m`
   - `.github/workflows/build_dylib.yml`
3. Trên GitHub, vào tab **Actions** $\rightarrow$ chọn **Build iOS KeyAuth Dylib** $\rightarrow$ bấm **Run workflow**.
4. Quá trình biên dịch chỉ mất khoảng 30 - 45 giây. Sau khi hoàn tất, bạn tải file `KeyAuth-dylib-arm64.zip` trong mục **Artifacts**. Giải nén ra sẽ có file `KeyAuth.dylib` chuẩn `arm64`.

---

## Cách 2: Build Trực Tiếp Trên macOS (Nếu Có Máy Mac)
Chạy script:
```bash
chmod +x build_dylib.sh
./build_dylib.sh
```

---

## Cách 3: Inject Vào Game & Chống Bị Tắt Khi Ký ESign / Scarlet
1. Dùng công cụ `optool` hoặc ESign để nạp dylib vào file IPA:
   ```bash
   optool install -c load -p @executable_path/KeyAuth.dylib -t Payload/TargetApp.app/TargetApp
   ```
2. Dylib đã tích hợp sẵn symbol export:
   `_KeyAuth_EnforceProtection`
   Nếu game bị người dùng chỉnh sửa hoặc tắt dylib khi ký, app sẽ tự động crash ngay khi khởi động.

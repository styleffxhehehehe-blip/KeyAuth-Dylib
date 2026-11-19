// ==============================================================================
//  KeyAuth.m - Hệ Thống Bản Quyền & Xác Thực Thiết Bị iOS Dylib
//  Server Backend: https://server.xzy.io.vn
//  Bản quyền: server.xzy.io.vn • Admin: admin8888
// ==============================================================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <sys/utsname.h>
#import <sys/sysctl.h>
#import <dlfcn.h>
#import <objc/runtime.h>

#define SERVER_URL @"https://server.xzy.io.vn"
#define URL_SCHEME_PREFIX @"mygame"

// Key lưu trữ cục bộ
#define PREF_UID_KEY      @"KeyAuth_Device_UID"
#define PREF_SAVED_KEY    @"KeyAuth_License_Key"
#define PREF_EXPIRY_KEY   @"KeyAuth_Expiry_Date"

#pragma mark - 1. ANTI-DEBUGGING & ANTI-CRACK (BẢO VỆ CHỐNG HOOK/ATTACH)

typedef int (*ptrace_ptr_t)(int _request, pid_t _pid, caddr_t _addr, int _data);
#define PT_DENY_ATTACH 31

static void AntiDebugProtection(void) {
    // 1. Dùng ptrace từ chối debugger (LLDB, IDA, Frida)
    void* handle = dlopen(NULL, RTLD_GLOBAL | RTLD_NOW);
    ptrace_ptr_t ptrace_func = (ptrace_ptr_t)dlsym(handle, "ptrace");
    if (ptrace_func) {
        ptrace_func(PT_DENY_ATTACH, 0, 0, 0);
    }
    
    // 2. Kiểm tra cờ P_TRACED qua sysctl
    int name[4];
    struct kinfo_proc info;
    size_t info_size = sizeof(info);
    info.kp_proc.p_flag = 0;
    name[0] = CTL_KERN;
    name[1] = KERN_PROC;
    name[2] = KERN_PROC_PID;
    name[3] = getpid();
    if (sysctl(name, 4, &info, &info_size, NULL, 0) == 0) {
        if ((info.kp_proc.p_flag & P_TRACED) != 0) {
            // Đang bị theo dõi bởi Debugger -> Thoát ngay lập tức
            exit(0);
        }
    }
}

#pragma mark - 2. NHẬN DIỆN CHÍNH XÁC DÒNG THIẾT BỊ (DEVICE MODEL) & PHIÊN BẢN IOS

@interface DeviceHelper : NSObject
+ (NSString *)getDeviceModelName;
+ (NSString *)getIOSVersion;
@end

@implementation DeviceHelper

+ (NSString *)getIOSVersion {
    return [[UIDevice currentDevice] systemVersion];
}

+ (NSString *)getDeviceModelName {
    struct utsname systemInfo;
    uname(&systemInfo);
    NSString *code = [NSString stringWithCString:systemInfo.machine encoding:NSUTF8StringEncoding];
    
    // Bảng ánh xạ mã phần cứng Apple sang Tên máy thực tế hiển thị trên Web Admin
    static NSDictionary *deviceMap = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        deviceMap = @{
            // iPhone 16 Series
            @"iPhone17,1": @"iPhone 16 Pro",
            @"iPhone17,2": @"iPhone 16 Pro Max",
            @"iPhone17,3": @"iPhone 16",
            @"iPhone17,4": @"iPhone 16 Plus",

            // iPhone 15 Series
            @"iPhone16,1": @"iPhone 15 Pro",
            @"iPhone16,2": @"iPhone 15 Pro Max",
            @"iPhone15,4": @"iPhone 15",
            @"iPhone15,5": @"iPhone 15 Plus",

            // iPhone 14 Series
            @"iPhone15,2": @"iPhone 14 Pro",
            @"iPhone15,3": @"iPhone 14 Pro Max",
            @"iPhone14,7": @"iPhone 14",
            @"iPhone14,8": @"iPhone 14 Plus",

            // iPhone 13 Series
            @"iPhone14,2": @"iPhone 13 Pro",
            @"iPhone14,3": @"iPhone 13 Pro Max",
            @"iPhone14,5": @"iPhone 13",
            @"iPhone14,4": @"iPhone 13 mini",

            // iPhone 12 Series
            @"iPhone13,3": @"iPhone 12 Pro",
            @"iPhone13,4": @"iPhone 12 Pro Max",
            @"iPhone13,2": @"iPhone 12",
            @"iPhone13,1": @"iPhone 12 mini",

            // iPhone 11 Series
            @"iPhone12,1": @"iPhone 11",
            @"iPhone12,3": @"iPhone 11 Pro",
            @"iPhone12,5": @"iPhone 11 Pro Max",

            // iPhone X / XS / XR / SE
            @"iPhone11,2": @"iPhone XS",
            @"iPhone11,4": @"iPhone XS Max",
            @"iPhone11,6": @"iPhone XS Max (China)",
            @"iPhone11,8": @"iPhone XR",
            @"iPhone10,3": @"iPhone X",
            @"iPhone10,6": @"iPhone X",
            @"iPhone12,8": @"iPhone SE (2nd gen)",
            @"iPhone14,6": @"iPhone SE (3rd gen)",

            // Simulator
            @"x86_64": @"iPhone Simulator (x64)",
            @"arm64":  @"iPhone Simulator (arm64)"
        };
    });

    NSString *name = deviceMap[code];
    if (name) {
        return name;
    }
    if ([code hasPrefix:@"iPad"]) {
        return [NSString stringWithFormat:@"iPad (%@)", code];
    }
    return code; // Trả về raw code nếu máy mới ra mắt
}

@end

#pragma mark - 3. NETWORK API CLIENT (GỬI TÍN HIỆU MODEL, IOS & XÁC THỰC KEY)

@interface KeyAuthClient : NSObject
+ (void)sendDeviceSignal:(NSString *)uid completion:(void(^)(BOOL ok))completion;
+ (void)verifyLicenseKey:(NSString *)key uid:(NSString *)uid completion:(void(^)(BOOL success, NSString *status, NSString *message, NSString *expiry))completion;
+ (void)requestGetKeyURLWithUID:(NSString *)uid completion:(void(^)(NSString *targetUrl))completion;
@end

@implementation KeyAuthClient

// Gọi API lấy đường dẫn web vượt link (bbmkts.com)
+ (void)requestGetKeyURLWithUID:(NSString *)uid completion:(void(^)(NSString *targetUrl))completion {
    NSString *cleanUid = uid ? [uid stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]] : @"";
    NSString *apiUrl = [NSString stringWithFormat:@"%@/api/get-key?uid=%@&format=json", SERVER_URL, cleanUid];
    
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:apiUrl]];
    [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
    [req setValue:@"KeyAuth-iOS-Dylib/2.0" forHTTPHeaderField:@"User-Agent"];
    
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error || !data) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion([NSString stringWithFormat:@"%@/api/get-key?uid=%@", SERVER_URL, cleanUid]);
            });
            return;
        }
        
        NSError *jsonErr;
        NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jsonErr];
        NSString *destUrl = json[@"url"];
        if (!destUrl || destUrl.length == 0) {
            destUrl = [NSString stringWithFormat:@"%@/api/get-key?uid=%@", SERVER_URL, cleanUid];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            completion(destUrl);
        });
    }] resume];
}

// Gửi tín hiệu thông tin máy (Model, iOS, UID) về Web Dashboard
+ (void)sendDeviceSignal:(NSString *)uid completion:(void(^)(BOOL ok))completion {
    if (!uid || uid.length == 0) return;
    
    NSString *model = [DeviceHelper getDeviceModelName];
    NSString *iosVer = [DeviceHelper getIOSVersion];
    NSString *bundleId = [[NSBundle mainBundle] bundleIdentifier] ?: @"";

    NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@/api/device/register", SERVER_URL]];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    [request setHTTPMethod:@"POST"];
    [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [request setValue:@"KeyAuth-iOS-Dylib/2.0" forHTTPHeaderField:@"User-Agent"];

    NSDictionary *body = @{
        @"uid": uid,
        @"device_model": model,
        @"ios_version": iosVer,
        @"bundle_id": bundleId
    };

    NSError *err;
    NSData *postData = [NSJSONSerialization dataWithJSONObject:body options:0 error:&err];
    [request setHTTPBody:postData];

    [[[NSURLSession sharedSession] dataTaskWithRequest:request completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (completion) {
            completion(error == nil);
        }
    }] resume];
}

// Xác thực Key bản quyền với Server (Tự động bind máy + Chống chia sẻ key)
+ (void)verifyLicenseKey:(NSString *)key uid:(NSString *)uid completion:(void(^)(BOOL success, NSString *status, NSString *message, NSString *expiry))completion {
    NSString *model = [DeviceHelper getDeviceModelName];
    NSString *iosVer = [DeviceHelper getIOSVersion];

    NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@/api/verify", SERVER_URL]];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    [request setHTTPMethod:@"POST"];
    [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [request setValue:@"KeyAuth-iOS-Dylib/2.0" forHTTPHeaderField:@"User-Agent"];

    NSDictionary *body = @{
        @"key": key ?: @"",
        @"uid": uid ?: @"",
        @"device_model": model,
        @"ios_version": iosVer
    };

    NSData *postData = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    [request setHTTPBody:postData];

    [[[NSURLSession sharedSession] dataTaskWithRequest:request completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error || !data) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(NO, @"NETWORK_ERROR", @"Không thể kết nối đến máy chủ xác thực!", nil);
            });
            return;
        }

        NSError *jsonErr;
        NSDictionary *res = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jsonErr];
        BOOL ok = [res[@"success"] boolValue];
        NSString *status = res[@"status"] ?: res[@"error"] ?: @"UNKNOWN";
        NSString *msg = res[@"message"] ?: @"Phản hồi không hợp lệ.";
        NSString *exp = res[@"expires_at"];

        dispatch_async(dispatch_get_main_queue(), ^{
            completion(ok, status, msg, exp);
        });
    }] resume];
}

@end

#pragma mark - 4. GIAO DIỆN ĐĂNG NHẬP DARK-MODE (CHUẨN GIAO DIỆN THEO ẢNH YÊU CẦU)

@interface KeyAuthLoginView : UIView <UITextFieldDelegate>
@property (nonatomic, strong) UIView *cardView;
@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UILabel *deviceInfoLabel;
@property (nonatomic, strong) UITextField *keyTextField;
@property (nonatomic, strong) UIButton *getKeyButton;
@property (nonatomic, strong) UIButton *loginButton;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@property (nonatomic, strong) UILabel *statusLabel;
@end

@implementation KeyAuthLoginView

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        [self setupUI];
    }
    return self;
}

- (void)setupUI {
    self.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.75];
    self.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;

    // Card chính giữa màn hình (Màu xám đen tối #131d31 / #161b22)
    CGFloat cardWidth = 330.0;
    CGFloat cardHeight = 260.0;
    self.cardView = [[UIView alloc] initWithFrame:CGRectMake((self.bounds.size.width - cardWidth)/2, (self.bounds.size.height - cardHeight)/2, cardWidth, cardHeight)];
    self.cardView.backgroundColor = [UIColor colorWithRed:19/255.0 green:29/255.0 blue:49/255.0 alpha:0.96];
    self.cardView.layer.cornerRadius = 18.0;
    self.cardView.layer.borderWidth = 1.0;
    self.cardView.layer.borderColor = [UIColor colorWithRed:30/255.0 green:41/255.0 blue:59/255.0 alpha:1.0].CGColor;
    self.cardView.layer.masksToBounds = YES;
    self.cardView.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin | UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleBottomMargin;
    [self addSubview:self.cardView];

    // Tiêu đề "Login" căn lề trái như hình
    self.titleLabel = [[UILabel alloc] initWithFrame:CGRectMake(22, 18, 160, 28)];
    self.titleLabel.text = @"Login";
    self.titleLabel.font = [UIFont systemFontOfSize:22 weight:UIFontWeightBold];
    self.titleLabel.textColor = [UIColor whiteColor];
    [self.cardView addSubview:self.titleLabel];

    // Label hiển thị Tên máy và iOS version (Nhỏ, màu xám xanh phía góc phải)
    NSString *devDesc = [NSString stringWithFormat:@"%@ • iOS %@", [DeviceHelper getDeviceModelName], [DeviceHelper getIOSVersion]];
    self.deviceInfoLabel = [[UILabel alloc] initWithFrame:CGRectMake(160, 22, cardWidth - 180, 20)];
    self.deviceInfoLabel.text = devDesc;
    self.deviceInfoLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightMedium];
    self.deviceInfoLabel.textColor = [UIColor colorWithRed:56/255.0 green:189/255.0 blue:248/255.0 alpha:1.0];
    self.deviceInfoLabel.textAlignment = NSTextAlignmentRight;
    [self.cardView addSubview:self.deviceInfoLabel];

    // Ô nhập Textfield (Khung bo tròn, nền đen tối #0b0f19)
    self.keyTextField = [[UITextField alloc] initWithFrame:CGRectMake(20, 60, cardWidth - 40, 44)];
    self.keyTextField.backgroundColor = [UIColor colorWithRed:11/255.0 green:15/255.0 blue:25/255.0 alpha:1.0];
    self.keyTextField.textColor = [UIColor whiteColor];
    self.keyTextField.font = [UIFont systemFontOfSize:14 weight:UIFontWeightMedium];
    self.keyTextField.attributedPlaceholder = [[NSAttributedString alloc] initWithString:@"Nhập License Key của bạn..." attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:0.5 alpha:1.0]}];
    self.keyTextField.layer.cornerRadius = 10.0;
    self.keyTextField.layer.borderWidth = 1.0;
    self.keyTextField.layer.borderColor = [UIColor colorWithRed:40/255.0 green:53/255.0 blue:72/255.0 alpha:1.0].CGColor;
    
    // Padding lề trái cho textfield
    UIView *paddingView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 14, 44)];
    self.keyTextField.leftView = paddingView;
    self.keyTextField.leftViewMode = UITextFieldViewModeAlways;
    self.keyTextField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    self.keyTextField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.keyTextField.delegate = self;
    
    // Tự điền key đã lưu nếu có
    NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:PREF_SAVED_KEY];
    if (savedKey) {
        self.keyTextField.text = savedKey;
    }
    [self.cardView addSubview:self.keyTextField];

    // Label trạng thái thông báo kết quả
    self.statusLabel = [[UILabel alloc] initWithFrame:CGRectMake(20, 110, cardWidth - 40, 36)];
    self.statusLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightRegular];
    self.statusLabel.numberOfLines = 2;
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    
    // Kiểm tra UID ban đầu để nhắc nhở người dùng
    NSString *currentUid = [[NSUserDefaults standardUserDefaults] stringForKey:PREF_UID_KEY];
    if (!currentUid || currentUid.length == 0) {
        self.statusLabel.textColor = [UIColor colorWithRed:251/255.0 green:191/255.0 blue:36/255.0 alpha:1.0];
        self.statusLabel.text = @"⚠️ Lần đầu: Bấm 'GET KEY' để cài Cấu hình lấy UID!";
    } else {
        self.statusLabel.textColor = [UIColor colorWithRed:56/255.0 green:189/255.0 blue:248/255.0 alpha:1.0];
        self.statusLabel.text = @"Nhập Key hoặc bấm 'GET KEY' để nhận key 24h.";
    }
    [self.cardView addSubview:self.statusLabel];

    // Nút GET KEY (Bên trái, màu xanh lam #0284c7)
    CGFloat btnWidth = (cardWidth - 50) / 2;
    self.getKeyButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.getKeyButton.frame = CGRectMake(20, 160, btnWidth, 42);
    self.getKeyButton.backgroundColor = [UIColor colorWithRed:2/255.0 green:132/255.0 blue:199/255.0 alpha:1.0];
    [self.getKeyButton setTitle:@"GET KEY" forState:UIControlStateNormal];
    [self.getKeyButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    self.getKeyButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    self.getKeyButton.layer.cornerRadius = 10.0;
    [self.getKeyButton addTarget:self action:@selector(onGetKeyPressed) forControlEvents:UIControlEventTouchUpInside];
    [self.cardView addSubview:self.getKeyButton];

    // Nút LOGIN (Bên phải, màu xanh ngọc / xanh lá #10b981)
    self.loginButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.loginButton.frame = CGRectMake(cardWidth - 20 - btnWidth, 160, btnWidth, 42);
    self.loginButton.backgroundColor = [UIColor colorWithRed:16/255.0 green:185/255.0 blue:129/255.0 alpha:1.0];
    [self.loginButton setTitle:@"LOGIN" forState:UIControlStateNormal];
    [self.loginButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    self.loginButton.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    self.loginButton.layer.cornerRadius = 10.0;
    [self.loginButton addTarget:self action:@selector(onLoginPressed) forControlEvents:UIControlEventTouchUpInside];
    [self.cardView addSubview:self.loginButton];

    // Spinner tải dữ liệu
    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.spinner.color = [UIColor whiteColor];
    self.spinner.center = self.loginButton.center;
    self.spinner.hidesWhenStopped = YES;
    [self.cardView addSubview:self.spinner];

    // Footer copyright
    UILabel *footer = [[UILabel alloc] initWithFrame:CGRectMake(0, 218, cardWidth, 20)];
    footer.text = @"server.xzy.io.vn • Anti-Share Protection";
    footer.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightLight];
    footer.textColor = [UIColor colorWithWhite:0.5 alpha:1.0];
    footer.textAlignment = NSTextAlignmentCenter;
    [self.cardView addSubview:footer];
}

// Xử lý khi nhấn nút "GET KEY":
// - Lần đầu (chưa có UID): Bắt buộc mở Safari tải file cấu hình .mobileconfig để lấy UID chuẩn
// - Lần sau (đã có UID): Tự động gọi API rút gọn link bbmkts.com và chuyển hướng sang web vượt
- (void)onGetKeyPressed {
    NSString *uid = [[NSUserDefaults standardUserDefaults] stringForKey:PREF_UID_KEY];
    
    // 1. LẦN ĐẦU CHƯA CÓ UID -> BẮT BUỘC TẢI CẤU HÌNH .mobileconfig
    if (!uid || uid.length == 0) {
        self.statusLabel.textColor = [UIColor colorWithRed:251/255.0 green:191/255.0 blue:36/255.0 alpha:1.0];
        self.statusLabel.text = @"Lần đầu: Đang mở Safari tải Cấu hình lấy UID...";

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSURL *profileUrl = [NSURL URLWithString:[NSString stringWithFormat:@"%@/get-profile", SERVER_URL]];
            if ([[UIApplication sharedApplication] canOpenURL:profileUrl]) {
                [[UIApplication sharedApplication] openURL:profileUrl options:@{} completionHandler:nil];
            }
        });
        return;
    }

    // 2. ĐÃ CÓ UID -> GỌI API RÚT GỌN LINK BBMKTS.COM VÀ MỞ WEB VƯỢT LINK
    [self setUIBusy:YES];
    self.statusLabel.textColor = [UIColor colorWithRed:56/255.0 green:189/255.0 blue:248/255.0 alpha:1.0];
    self.statusLabel.text = @"Đang gọi API tạo link vượt...";

    [KeyAuthClient requestGetKeyURLWithUID:uid completion:^(NSString *targetUrl) {
        [self setUIBusy:NO];
        self.statusLabel.textColor = [UIColor colorWithRed:52/255.0 green:211/255.0 blue:153/255.0 alpha:1.0];
        self.statusLabel.text = @"Đang chuyển hướng sang web vượt link...";

        NSURL *url = [NSURL URLWithString:targetUrl];
        if ([[UIApplication sharedApplication] canOpenURL:url]) {
            [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
        }
    }];
}

// Xử lý khi nhấn nút "LOGIN": Kiểm tra Key, bind thiết bị, so khớp UID
- (void)onLoginPressed {
    [self endEditing:YES];
    NSString *inputKey = [self.keyTextField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (inputKey.length == 0) {
        self.statusLabel.textColor = [UIColor colorWithRed:248/255.0 green:113/255.0 blue:113/255.0 alpha:1.0];
        self.statusLabel.text = @"⚠️ Vui lòng nhập Key bản quyền!";
        return;
    }

    NSString *uid = [[NSUserDefaults standardUserDefaults] stringForKey:PREF_UID_KEY];
    if (!uid || uid.length == 0) {
        self.statusLabel.textColor = [UIColor colorWithRed:251/255.0 green:191/255.0 blue:36/255.0 alpha:1.0];
        self.statusLabel.text = @"⚠️ Thiết bị chưa có UID! Bấm 'GET KEY' để kích hoạt.";
        return;
    }

    [self setUIBusy:YES];
    self.statusLabel.text = @"Đang xác thực với máy chủ...";
    self.statusLabel.textColor = [UIColor colorWithRed:56/255.0 green:189/255.0 blue:248/255.0 alpha:1.0];

    [KeyAuthClient verifyLicenseKey:inputKey uid:uid completion:^(BOOL success, NSString *status, NSString *message, NSString *expiry) {
        [self setUIBusy:NO];
        if (success) {
            // Lưu Key hợp lệ vào bộ nhớ
            [[NSUserDefaults standardUserDefaults] setObject:inputKey forKey:PREF_SAVED_KEY];
            [[NSUserDefaults standardUserDefaults] setObject:expiry forKey:PREF_EXPIRY_KEY];
            [[NSUserDefaults standardUserDefaults] synchronize];

            self.statusLabel.textColor = [UIColor colorWithRed:52/255.0 green:211/255.0 blue:153/255.0 alpha:1.0];
            self.statusLabel.text = [NSString stringWithFormat:@"Đăng nhập thành công!\nHạn dùng: %@", expiry ?: @"Vĩnh viễn"];

            // Ẩn bảng đăng nhập mượt mà sau 0.8s
            [UIView animateWithDuration:0.5 delay:0.8 options:0 animations:^{
                self.alpha = 0.0;
            } completion:^(BOOL finished) {
                [self removeFromSuperview];
            }];
        } else {
            self.statusLabel.textColor = [UIColor colorWithRed:248/255.0 green:113/255.0 blue:113/255.0 alpha:1.0];
            self.statusLabel.text = message ?: @"Xác thực thất bại!";
        }
    }];
}

- (void)setUIBusy:(BOOL)busy {
    self.getKeyButton.enabled = !busy;
    self.loginButton.enabled = !busy;
    self.keyTextField.enabled = !busy;
    if (busy) {
        [self.loginButton setTitle:@"" forState:UIControlStateNormal];
        [self.spinner startAnimating];
    } else {
        [self.loginButton setTitle:@"LOGIN" forState:UIControlStateNormal];
        [self.spinner stopAnimating];
    }
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    [self onLoginPressed];
    return YES;
}

@end

#pragma mark - 5. QUẢN LÝ VÒNG ĐỜI VÀ BẮT URL SCHEME (mygame://auth?uid=...)

@interface KeyAuthManager : NSObject
+ (instancetype)sharedInstance;
- (void)attachLoginUI;
- (void)handleOpenURL:(NSURL *)url;
@end

@implementation KeyAuthManager

+ (instancetype)sharedInstance {
    static KeyAuthManager *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[KeyAuthManager alloc] init];
    });
    return instance;
}

- (void)handleOpenURL:(NSURL *)url {
    if (!url) return;
    if ([[url scheme] isEqualToString:URL_SCHEME_PREFIX] && [[url host] isEqualToString:@"auth"]) {
        NSURLComponents *components = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
        NSString *incomingUid = nil;
        NSString *incomingKey = nil;

        for (NSURLQueryItem *item in components.queryItems) {
            if ([item.name isEqualToString:@"uid"] && item.value.length > 0) {
                incomingUid = item.value;
            } else if ([item.name isEqualToString:@"key"] && item.value.length > 0) {
                incomingKey = item.value;
            }
        }

        if (incomingUid) {
            [[NSUserDefaults standardUserDefaults] setObject:incomingUid forKey:PREF_UID_KEY];
            [[NSUserDefaults standardUserDefaults] synchronize];

            // Gửi ngay tín hiệu máy (Model + iOS + UID) lên server
            [KeyAuthClient sendDeviceSignal:incomingUid completion:^(BOOL ok) {
                NSLog(@"[KeyAuth] Đã gửi tín hiệu thiết bị lên server.xzy.io.vn: %@", ok ? @"OK" : @"FAILED");
            }];
        }

        if (incomingKey) {
            [[NSUserDefaults standardUserDefaults] setObject:incomingKey forKey:PREF_SAVED_KEY];
            [[NSUserDefaults standardUserDefaults] synchronize];
        }

        // Cập nhật lại UI nếu đang hiển thị
        dispatch_async(dispatch_get_main_queue(), ^{
            UIWindow *win = [UIApplication sharedApplication].keyWindow;
            for (UIView *sub in win.subviews) {
                if ([sub isKindOfClass:[KeyAuthLoginView class]]) {
                    KeyAuthLoginView *lv = (KeyAuthLoginView *)sub;
                    if (incomingKey) {
                        lv.keyTextField.text = incomingKey;
                        // Tự động kích hoạt đăng nhập ngay lập tức sau khi vượt link
                        [lv onLoginPressed];
                    } else if (incomingUid) {
                        lv.statusLabel.textColor = [UIColor colorWithRed:52/255.0 green:211/255.0 blue:153/255.0 alpha:1.0];
                        lv.statusLabel.text = @"Đã lấy UID thành công! Bạn có thể bấm GET KEY để nhận key.";
                    }
                }
            }
        });
    }
}

- (void)attachLoginUI {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *window = [UIApplication sharedApplication].keyWindow;
        if (!window) {
            NSArray *windows = [UIApplication sharedApplication].windows;
            if (windows.count > 0) window = windows.firstObject;
        }
        if (!window) return;

        // Kiểm tra xem đã có màn hình Login chưa
        for (UIView *sub in window.subviews) {
            if ([sub isKindOfClass:[KeyAuthLoginView class]]) return;
        }

        // Tự động kiểm tra Key cũ đã lưu
        NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:PREF_SAVED_KEY];
        NSString *savedUid = [[NSUserDefaults standardUserDefaults] stringForKey:PREF_UID_KEY];
        
        if (savedKey && savedUid) {
            // Xác thực ngầm trong nền
            [KeyAuthClient verifyLicenseKey:savedKey uid:savedUid completion:^(BOOL success, NSString *status, NSString *message, NSString *expiry) {
                if (!success) {
                    // Nếu key đã hết hạn hoặc bị đổi máy -> Hiển thị Form Đăng Nhập
                    KeyAuthLoginView *loginView = [[KeyAuthLoginView alloc] initWithFrame:window.bounds];
                    loginView.statusLabel.text = message;
                    [window addSubview:loginView];
                }
            }];
        } else {
            // Chưa có Key hoặc chưa có UID -> Hiển thị Form Đăng Nhập
            KeyAuthLoginView *loginView = [[KeyAuthLoginView alloc] initWithFrame:window.bounds];
            [window addSubview:loginView];
        }
    });
}

@end

#pragma mark - 6. HOOK OPENURL ĐỂ BẮT ĐƯỜNG DẪN TỪ PROFILE VỀ GAME

static BOOL (*orig_openURL_options)(id, SEL, UIApplication*, NSURL*, NSDictionary*);
static BOOL hooked_openURL_options(id self, SEL _cmd, UIApplication* app, NSURL* url, NSDictionary* options) {
    [[KeyAuthManager sharedInstance] handleOpenURL:url];
    if (orig_openURL_options) {
        return orig_openURL_options(self, _cmd, app, url, options);
    }
    return YES;
}

#pragma mark - 7. EXPORTED SYMBOL BẮT BUỘC (GIẢI PHÁP CHỐNG TẮT DYLIB KHI KÝ APP)

// Hàm này được export ra Mach-O header của Dylib.
// Bằng cách bind hàm này trực tiếp vào main() của game binary (hoặc UnityInitApplicationGraphics),
// nếu kẻ tấn công dùng ESign/Scarlet bỏ tick/tắt Dylib này, dyld của iOS sẽ không tìm thấy symbol:
// "dyld: Symbol not found: _KeyAuth_EnforceProtection" -> Game SẼ CRASH NGAY LẬP TỨC!
__attribute__((visibility("default")))
void KeyAuth_EnforceProtection(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        AntiDebugProtection();
        NSLog(@"[KeyAuth] EnforceProtection Verified. Dylib is ACTIVE.");
    });
}

#pragma mark - 8. CONSTRUCTOR TỰ ĐỘNG CHẠY KHI DYLIB ĐƯỢC LOAD

__attribute__((constructor))
static void KeyAuth_Constructor(void) {
    // 1. Kích hoạt chống Debugger & Frida
    AntiDebugProtection();

    // 2. Chờ ứng dụng khởi tạo UI xong rồi hiển thị Form Đăng nhập
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                      object:nil
                                                       queue:[NSOperationQueue mainQueue]
                                                  usingBlock:^(NSNotification * _Nonnull note) {
        // Hook AppDelegate openURL
        id delegate = [[UIApplication sharedApplication] delegate];
        if (delegate) {
            Class delClass = [delegate class];
            SEL openSel = @selector(application:openURL:options:);
            Method m = class_getInstanceMethod(delClass, openSel);
            if (m) {
                orig_openURL_options = (BOOL(*)(id,SEL,UIApplication*,NSURL*,NSDictionary*))method_getImplementation(m);
                class_replaceMethod(delClass, openSel, (IMP)hooked_openURL_options, method_getTypeEncoding(m));
            }
        }

        // Đính kèm giao diện Đăng nhập
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[KeyAuthManager sharedInstance] attachLoginUI];
        });
    }];
}

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

static NSString *const kOwner = @"zBZ8wUrKba";
static NSString *const kName = @"Styleffxhehehehe's Application";
static NSString *const kAPI = @"https://keyauth.win/api/1.2/";
static NSString *const kSaved = @"KeyAuth_License";

static UIViewController *topVC(void) {
    UIWindow *win = UIApplication.sharedApplication.windows.firstObject;
    UIViewController *vc = win.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    return vc;
}

static void verifyKey(NSString *key);

static void showPrompt(NSString *err) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIAlertController *al = [UIAlertController alertControllerWithTitle:@"Key Required" message:(err ?: @"Enter your license key") preferredStyle:UIAlertControllerStyleAlert];
        [al addTextFieldWithConfigurationHandler:^(UITextField *tf) {
            tf.placeholder = @"KEYAUTH-XXXX-XXXX";
        }];
        [al addAction:[UIAlertAction actionWithTitle:@"Verify" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
            NSString *key = al.textFields.firstObject.text;
            if (key.length > 5) verifyKey(key);
            else dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ showPrompt(@"Key is empty!"); });
        }]];
        [topVC() presentViewController:al animated:YES completion:nil];
    });
}

static void verifyKey(NSString *key) {
    NSString *encName = [kName stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]];
    NSString *initURL = [NSString stringWithFormat:@"%@?type=init&ver=1.0&name=%@&ownerid=%@", kAPI, encName, kOwner];
    [[NSURLSession.sharedSession dataTaskWithURL:[NSURL URLWithString:initURL] completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        if (e || !d) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ showPrompt(@"Network error!"); });
            return;
        }
        NSDictionary *json = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        if (![json[@"success"] boolValue]) {
            NSString *m = json[@"message"] ?: @"Init failed";
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ showPrompt(m); });
            return;
        }
        NSString *sid = json[@"sessionid"];
        NSString *encKey = [key stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLQueryAllowedCharacterSet]];
        NSString *licURL = [NSString stringWithFormat:@"%@?type=license&key=%@&sessionid=%@&name=%@&ownerid=%@", kAPI, encKey, sid, encName, kOwner];
        [[NSURLSession.sharedSession dataTaskWithURL:[NSURL URLWithString:licURL] completionHandler:^(NSData *d2, NSURLResponse *r2, NSError *e2) {
            NSDictionary *j2 = d2 ? [NSJSONSerialization JSONObjectWithData:d2 options:0 error:nil] : nil;
            if ([j2[@"success"] boolValue]) {
                [[NSUserDefaults standardUserDefaults] setObject:key forKey:kSaved];
                [[NSUserDefaults standardUserDefaults] synchronize];
                dispatch_async(dispatch_get_main_queue(), ^{
                    UIAlertController *ok = [UIAlertController alertControllerWithTitle:@"Success" message:@"Key Valid!" preferredStyle:UIAlertControllerStyleAlert];
                    [ok addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
                    [topVC() presentViewController:ok animated:YES completion:nil];
                });
            } else {
                NSString *m = j2[@"message"] ?: @"Invalid or expired key";
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ showPrompt(m); });
            }
        }] resume];
    }] resume];
}

__attribute__((constructor)) static void initKeyGate(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSString *saved = [[NSUserDefaults standardUserDefaults] stringForKey:kSaved];
        if (saved.length > 5) verifyKey(saved);
        else showPrompt(nil);
    });
}
__attribute__((visibility("default"))) void KeyAuth_EnforceProtection(void) {}

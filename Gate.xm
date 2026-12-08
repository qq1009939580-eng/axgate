// AXGate 联网版 —— 对接 XY验证（网络验证系统）的卡密门禁 dylib
// 编译目标：arm64 + arm64e，iOS 14+
//
// 协议（已实测通过）：
//   GET /api/app/get_app_info?appid=&timestamp=&signature=
//       sign = md5("appid={appid}&timestamp={ts}&key={appkey}")
//   GET /api/card_app/check?appid=&machine_code=&card=&timestamp=&signature=
//       sign = md5("appid={appid}&machine_code={mc}&card={card}&timestamp={ts}&key={appkey}")
//   GET /api/card_app/self_service_unbinding?...&user_token=
//       返回 code=1 为成功，其余 code 的 message 可直接展示
//
// Info.plist 配置项：
//   XYAppID   = 平台后台创建应用后得到的 appid（必填）
//   XYAppKey  = 该应用的 appkey（必填）
//   XYHost    = 服务器地址，默认 120.79.202.10
//   XYPort    = 端口，默认 80
//   XYTitle   = 弹窗标题（可选，服务端 ui_config.title 优先）
//   XYGrace   = 断网宽限天数（可选，默认 0 = 断网即拦截）
// ---------------------------------------------------------------------------

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>
#import <Security/Security.h>
#import <string.h>

static UIWindow *gGateWindow = nil;
static NSTimer *gReassertTimer = nil;
static BOOL gUnlocked = NO;

void AXUnlock(void);

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------
static id AXCfgRaw(NSString *key) {
    return [[NSBundle mainBundle] objectForInfoDictionaryKey:key];
}

static NSString *AXCfg(NSString *key, NSString *fallback) {
    id v = AXCfgRaw(key);
    if (!v) return fallback;
    NSString *s = [v isKindOfClass:[NSString class]] ? v : [v description];
    return s.length ? s : fallback;
}

static NSString *AXHost(void) { return AXCfg(@"XYHost", @"120.79.202.10"); }
static NSInteger AXPort(void)  { return [AXCfg(@"XYPort", @"80") integerValue] ?: 80; }
static NSString *AXAppID(void) { return AXCfg(@"XYAppID", @""); }
static NSString *AXAppKey(void){ return AXCfg(@"XYAppKey", @""); }
static NSInteger AXGrace(void) { return [AXCfg(@"XYGrace", @"0") integerValue]; }

static NSString *AXDeviceID(void) {
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    NSString *saved = [d stringForKey:@"axgate.device"];
    if (saved.length) return saved;
    NSString *fresh = [[[UIDevice currentDevice] identifierForVendor] UUIDString]
                      ?: [[NSUUID UUID] UUIDString];
    [d setObject:fresh forKey:@"axgate.device"];
    [d synchronize];
    return fresh;
}

// ---------------------------------------------------------------------------
// 签名与请求
// ---------------------------------------------------------------------------
static NSString *AXMD5(NSString *s) {
    NSData *data = [s dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *out = [NSMutableString stringWithCapacity:CC_MD5_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) [out appendFormat:@"%02x", digest[i]];
    return out;
}

// 只保留 RFC3986 允许的字符，其余 %XX
static NSString *AXEscape(NSString *s) {
    static NSString *allowed = @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";
    NSCharacterSet *ok = [NSCharacterSet characterSetWithCharactersInString:allowed];
    NSMutableString *out = [NSMutableString string];
    const char *utf8 = s.UTF8String ?: "";
    for (size_t i = 0; i < strlen(utf8); i++) {
        unichar c = (unsigned char)utf8[i];
        if ([ok characterIsMember:c]) {
            [out appendFormat:@"%c", (char)c];
        } else {
            [out appendFormat:@"%%%02X", (unsigned char)c];
        }
    }
    return out;
}

// 同步 GET，返回解析后的 JSON 字典；失败返回 nil 并带出错误说明
static NSDictionary *AXHttpGet(NSString *pathAndQuery, NSString **errorOut) {
    NSString *host = AXHost();
    NSInteger port = AXPort();
    NSString *urlStr = [NSString stringWithFormat:@"http://%@:%ld%@", host, (long)port, pathAndQuery];
    NSURL *url = [NSURL URLWithString:urlStr];
    if (!url) { if (errorOut) *errorOut = @"地址无效"; return nil; }

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.timeoutInterval = 10.0;
    [req setValue:@"AXGate/1.0 (iOS)" forHTTPHeaderField:@"User-Agent"];
    [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

    __block NSData *respData = nil;
    __block NSError *respErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[[NSURLSession sharedSession] dataTaskWithRequest:req
                                    completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        respData = data;
        respErr = err;
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15 * NSEC_PER_SEC)));

    if (!respData) {
        if (errorOut) *errorOut = respErr.localizedDescription ?: @"网络连接失败";
        return nil;
    }
    id obj = [NSJSONSerialization JSONObjectWithData:respData options:0 error:NULL];
    if (![obj isKindOfClass:[NSDictionary class]]) {
        if (errorOut) *errorOut = @"服务器返回异常";
        return nil;
    }
    return (NSDictionary *)obj;
}

static NSDictionary *AXInnerData(NSDictionary *resp) {
    id d = resp[@"data"];
    if ([d isKindOfClass:[NSDictionary class]]) return (NSDictionary *)d;
    if ([d isKindOfClass:[NSString class]]) {
        id obj = [NSJSONSerialization JSONObjectWithData:
                  [(NSString *)d dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
        if ([obj isKindOfClass:[NSDictionary class]]) return (NSDictionary *)obj;
    }
    return @{};
}

static NSString *AXMessage(NSDictionary *resp) {
    id m = resp[@"message"];
    return [m isKindOfClass:[NSString class]] ? m : @"请求失败";
}

static NSInteger AXCode(NSDictionary *resp) {
    id c = resp[@"code"];
    return [c respondsToSelector:@selector(integerValue)] ? [c integerValue] : -999;
}

// ---------------------------------------------------------------------------
// 业务
// ---------------------------------------------------------------------------
// 拉应用配置：标题、输入框提示、公告
static NSDictionary *gUIConfig = nil;
static NSString *gNotice = nil;

static void AXFetchAppInfo(void) {
    NSString *appid = AXAppID();
    NSString *appkey = AXAppKey();
    if (!appid.length || !appkey.length) return;

    long long ts = (long long)[[NSDate date] timeIntervalSince1970];
    NSString *plain = [NSString stringWithFormat:@"appid=%@&timestamp=%lld&key=%@", appid, ts, appkey];
    NSString *sign = AXMD5(plain);
    NSString *q = [NSString stringWithFormat:@"/api/app/get_app_info?appid=%@&timestamp=%lld&signature=%@",
                   AXEscape(appid), ts, sign];

    NSString *err = nil;
    NSDictionary *resp = AXHttpGet(q, &err);
    if (!resp) return;
    NSDictionary *data = AXInnerData(resp);
    NSDictionary *cardCfg = data[@"card_app_config"];
    if ([cardCfg isKindOfClass:[NSDictionary class]]) {
        id ui = cardCfg[@"ui_config"];
        if ([ui isKindOfClass:[NSDictionary class]]) gUIConfig = ui;
        id n = cardCfg[@"notice"];
        if ([n isKindOfClass:[NSString class]] && [(NSString *)n length]) gNotice = n;
    }
}

// 校验卡密：返回 nil 表示通过，否则返回失败原因；*tokenOut 带出 token
static NSString *AXCheckCard(NSString *card, NSString **tokenOut, NSString **expireOut) {
    NSString *appid = AXAppID();
    NSString *appkey = AXAppKey();
    if (!appid.length || !appkey.length) return @"包内未配置 appid/appkey";

    NSString *mc = AXDeviceID();
    long long ts = (long long)[[NSDate date] timeIntervalSince1970];
    NSString *plain = [NSString stringWithFormat:
                       @"appid=%@&machine_code=%@&card=%@&timestamp=%lld&key=%@",
                       appid, mc, card, ts, appkey];
    NSString *sign = AXMD5(plain);
    NSString *q = [NSString stringWithFormat:
                   @"/api/card_app/check?appid=%@&machine_code=%@&card=%@&timestamp=%lld&signature=%@",
                   AXEscape(appid), AXEscape(mc), AXEscape(card), ts, sign];

    NSString *err = nil;
    NSDictionary *resp = AXHttpGet(q, &err);
    if (!resp) return err.length ? err : @"网络连接失败";

    NSInteger code = AXCode(resp);
    if (code != 1) return AXMessage(resp);

    NSDictionary *data = AXInnerData(resp);
    NSDictionary *info = data[@"cardInfo"];
    if (![info isKindOfClass:[NSDictionary class]]) info = @{};

    if (tokenOut) {
        id t = data[@"token"];
        *tokenOut = [t isKindOfClass:[NSString class]] ? t : @"";
    }
    if (expireOut) {
        id e = info[@"expireTimeStr"];
        *expireOut = [e isKindOfClass:[NSString class]] ? e : @"";
    }
    return nil;
}

// 自助解绑（换机时用）
static NSString *AXUnbind(NSString *card, NSString *token) {
    NSString *appid = AXAppID();
    NSString *appkey = AXAppKey();
    NSString *mc = AXDeviceID();
    long long ts = (long long)[[NSDate date] timeIntervalSince1970];
    NSString *plain = [NSString stringWithFormat:
                       @"appid=%@&machine_code=%@&card=%@&timestamp=%lld&key=%@",
                       appid, mc, card, ts, appkey];
    NSString *sign = AXMD5(plain);
    NSString *q = [NSString stringWithFormat:
                   @"/api/card_app/self_service_unbinding?appid=%@&machine_code=%@&card=%@&timestamp=%lld&signature=%@",
                   AXEscape(appid), AXEscape(mc), AXEscape(card), ts, sign];
    if (token.length) q = [q stringByAppendingFormat:@"&user_token=%@", AXEscape(token)];

    NSString *err = nil;
    NSDictionary *resp = AXHttpGet(q, &err);
    if (!resp) return err.length ? err : @"网络连接失败";
    return AXCode(resp) == 1 ? nil : AXMessage(resp);
}

// 激活记录存 Keychain（卸载重装不丢），同时留一份到 NSUserDefaults 做兜底
static NSString *AXKeychainGet(void) {
    NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                         (__bridge id)kSecAttrService: @"com.axgate.gate",
                         (__bridge id)kSecAttrAccount: @"record",
                         (__bridge id)kSecReturnData: @YES,
                         (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne };
    CFTypeRef out = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &out) != errSecSuccess) return nil;
    NSData *data = (__bridge_transfer NSData *)out;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static void AXKeychainSet(NSString *json) {
    NSDictionary *base = @{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                            (__bridge id)kSecAttrService: @"com.axgate.gate",
                            (__bridge id)kSecAttrAccount: @"record" };
    if (!json.length) { SecItemDelete((__bridge CFDictionaryRef)base); return; }
    NSData *data = [json dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *upd = @{ (__bridge id)kSecValueData: data,
                           (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly };
    OSStatus st = SecItemUpdate((__bridge CFDictionaryRef)base, (__bridge CFDictionaryRef)upd);
    if (st == errSecItemNotFound) {
        NSMutableDictionary *add = [base mutableCopy];
        [add addEntriesFromDictionary:upd];
        SecItemAdd((__bridge CFDictionaryRef)add, NULL);
    }
}

static NSDictionary *AXRecord(void) {
    NSString *json = AXKeychainGet();
    if (json.length) {
        id obj = [NSJSONSerialization JSONObjectWithData:[json dataUsingEncoding:NSUTF8StringEncoding]
                                                options:0 error:NULL];
        if ([obj isKindOfClass:[NSDictionary class]]) return (NSDictionary *)obj;
    }
    id v = [[NSUserDefaults standardUserDefaults] dictionaryForKey:@"axgate.record"];
    return [v isKindOfClass:[NSDictionary class]] ? v : nil;
}

static void AXSaveRecord(NSString *card, NSString *token, NSString *expire) {
    NSDictionary *rec = @{ @"card": card ?: @"",
                           @"token": token ?: @"",
                           @"expire": expire ?: @"",
                           @"device": AXDeviceID(),
                           @"verifiedAt": @([[NSDate date] timeIntervalSince1970]) };
    NSData *data = [NSJSONSerialization dataWithJSONObject:rec options:0 error:NULL];
    if (data) AXKeychainSet([[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding]);
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    [d setObject:rec forKey:@"axgate.record"];
    [d synchronize];
}

static void AXClearRecord(void) {
    AXKeychainSet(nil);
    NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
    [d removeObjectForKey:@"axgate.record"];
    [d synchronize];
}

// 服务端到期时间字符串 → NSDate（服务端多为 "yyyy-MM-dd HH:mm:ss"）
static NSDate *AXParseExpire(NSString *s) {
    if (!s.length) return nil;
    NSArray<NSString *> *fmts = @[ @"yyyy-MM-dd HH:mm:ss", @"yyyy-MM-dd HH:mm", @"yyyy-MM-dd" ];
    for (NSString *fmt in fmts) {
        NSDateFormatter *f = [[NSDateFormatter alloc] init];
        f.dateFormat = fmt;
        f.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        NSDate *d = [f dateFromString:s];
        if (d) return d;
    }
    return nil;
}

// 已激活状态下的服务端公告（内容变化才弹一次）
static void AXShowNoticeIfNeeded(void) {
    NSString *notice = gNotice;
    if (!notice.length) return;
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([[ud stringForKey:@"axgate.notice"] isEqualToString:notice]) return;
    [ud setObject:notice forKey:@"axgate.notice"];

    UIWindow *kw = [UIApplication sharedApplication].keyWindow ?: gGateWindow;
    UIViewController *top = kw.rootViewController;
    while (top.presentedViewController) top = top.presentedViewController;
    if (!top) return;

    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"公告"
                                                               message:notice
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"我知道了" style:UIAlertActionStyleDefault handler:nil]];
    [top presentViewController:ac animated:YES completion:nil];
}

// ---------------------------------------------------------------------------
// 界面
// ---------------------------------------------------------------------------
@interface AXGateViewController : UIViewController <UITextFieldDelegate>
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UITextField *cardField;
@property (nonatomic, strong) UIButton *actionButton;
@property (nonatomic, strong) UIButton *unbindButton;
@property (nonatomic, assign) BOOL busy;
@end

@implementation AXGateViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.05 green:0.05 blue:0.12 alpha:1.0];

    CGFloat w = self.view.bounds.size.width;
    CGFloat h = self.view.bounds.size.height;
    CGFloat pad = 24.0;

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(pad, 0, w - pad * 2, 44)];
    id t = gUIConfig[@"title"];
    if ([t isKindOfClass:[NSString class]] && [(NSString *)t length]) title.text = t;
    else title.text = AXCfg(@"XYTitle", @"卡密激活");
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont systemFontOfSize:30 weight:UIFontWeightHeavy];
    title.textAlignment = NSTextAlignmentCenter;
    title.center = CGPointMake(w / 2, h * 0.28);
    [self.view addSubview:title];

    if (gNotice.length) {
        UILabel *notice = [[UILabel alloc] initWithFrame:CGRectMake(pad, CGRectGetMaxY(title.frame) + 6, w - pad * 2, 40)];
        notice.text = gNotice;
        notice.textColor = [UIColor colorWithWhite:0.7 alpha:1.0];
        notice.font = [UIFont systemFontOfSize:12];
        notice.numberOfLines = 0;
        notice.textAlignment = NSTextAlignmentCenter;
        [self.view addSubview:notice];
    }

    UIView *box = [[UIView alloc] initWithFrame:CGRectMake(pad, CGRectGetMaxY(title.frame) + 54, w - pad * 2, 92)];
    box.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.06];
    box.layer.cornerRadius = 14;
    [self.view addSubview:box];

    UILabel *boxTitle = [[UILabel alloc] initWithFrame:CGRectMake(16, 12, box.bounds.size.width - 32, 18)];
    boxTitle.text = @"当前状态";
    boxTitle.textColor = [UIColor colorWithWhite:0.85 alpha:1.0];
    boxTitle.font = [UIFont systemFontOfSize:13 weight:UIFontWeightSemibold];
    [box addSubview:boxTitle];

    self.statusLabel = [[UILabel alloc] initWithFrame:CGRectMake(16, 34, box.bounds.size.width - 32, 46)];
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.font = [UIFont systemFontOfSize:13];
    [box addSubview:self.statusLabel];
    [self refreshStatus:@"等待卡密激活" error:NO];

    self.cardField = [[UITextField alloc] initWithFrame:CGRectMake(pad, CGRectGetMaxY(box.frame) + 18, w - pad * 2, 48)];
    id ph = gUIConfig[@"placeholder"];
    self.cardField.placeholder = ([ph isKindOfClass:[NSString class]] && [(NSString *)ph length])
                                 ? ph : @"请输入卡密";
    self.cardField.textColor = [UIColor whiteColor];
    self.cardField.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.08];
    self.cardField.layer.cornerRadius = 12;
    self.cardField.layer.borderWidth = 1;
    self.cardField.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.18].CGColor;
    self.cardField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.cardField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.cardField.clearButtonMode = UITextFieldViewModeWhileEditing;
    self.cardField.returnKeyType = UIReturnKeyDone;
    self.cardField.delegate = self;
    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    pasteBtn.frame = CGRectMake(0, 0, 56, 48);
    [pasteBtn setTitle:@"粘贴" forState:UIControlStateNormal];
    pasteBtn.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightMedium];
    [pasteBtn setTitleColor:[UIColor colorWithWhite:0.75 alpha:1.0] forState:UIControlStateNormal];
    [pasteBtn addTarget:self action:@selector(onPaste) forControlEvents:UIControlEventTouchUpInside];
    self.cardField.leftView = pasteBtn;
    self.cardField.leftViewMode = UITextFieldViewModeAlways;
    [self.view addSubview:self.cardField];

    self.actionButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.actionButton.frame = CGRectMake(pad, CGRectGetMaxY(self.cardField.frame) + 16, w - pad * 2, 52);
    self.actionButton.backgroundColor = [UIColor colorWithRed:0.45 green:0.36 blue:1.0 alpha:1.0];
    id bt = gUIConfig[@"right_text"];
    [self.actionButton setTitle:([bt isKindOfClass:[NSString class]] && [(NSString *)bt length]) ? bt : @"激活"
                       forState:UIControlStateNormal];
    [self.actionButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    self.actionButton.titleLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
    self.actionButton.layer.cornerRadius = 14;
    [self.actionButton addTarget:self action:@selector(onActivate) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.actionButton];

    self.unbindButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.unbindButton.frame = CGRectMake(pad, CGRectGetMaxY(self.actionButton.frame) + 10, w - pad * 2, 36);
    [self.unbindButton setTitle:@"换机了？自助解绑" forState:UIControlStateNormal];
    [self.unbindButton setTitleColor:[UIColor colorWithWhite:0.55 alpha:1.0] forState:UIControlStateNormal];
    self.unbindButton.titleLabel.font = [UIFont systemFontOfSize:13];
    [self.unbindButton addTarget:self action:@selector(onUnbind) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.unbindButton];

    UILabel *foot = [[UILabel alloc] initWithFrame:CGRectMake(pad, h - 44, w - pad * 2, 20)];
    foot.text = [NSString stringWithFormat:@"%@ · iOS %@",
                 [[UIDevice currentDevice] model], [[UIDevice currentDevice] systemVersion]];
    foot.textColor = [UIColor colorWithWhite:0.4 alpha:1.0];
    foot.font = [UIFont systemFontOfSize:11];
    foot.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:foot];

    // 键盘弹出时把界面整体上推，避免小屏机遮挡输入框和按钮
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onKeyboardFrame:)
                                                 name:UIKeyboardWillChangeFrameNotification
                                               object:nil];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)onKeyboardFrame:(NSNotification *)note {
    CGRect end = [note.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    CGFloat kbH = self.view.bounds.size.height - end.origin.y;
    CGFloat need = CGRectGetMaxY(self.actionButton.frame) + 12.0;
    CGFloat overlap = need - (self.view.bounds.size.height - kbH);
    CGFloat dy = overlap > 0 ? -overlap : 0;
    [UIView animateWithDuration:0.25 animations:^{
        self.view.transform = CGAffineTransformMakeTranslation(0, dy);
    }];
}

- (void)onPaste {
    NSString *s = [UIPasteboard generalPasteboard].string;
    if (!s.length) { [self refreshStatus:@"剪贴板是空的" error:YES]; return; }
    self.cardField.text = [s stringByTrimmingCharactersInSet:
                           [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    [self refreshStatus:@"已粘贴卡密" error:NO];
}

- (void)refreshStatus:(NSString *)text error:(BOOL)isError {
    self.statusLabel.text = text;
    self.statusLabel.textColor = isError ? [UIColor colorWithRed:1.0 green:0.45 blue:0.45 alpha:1.0]
                                         : [UIColor colorWithRed:0.45 green:1.0 blue:0.6 alpha:1.0];
}

- (void)setBusy:(BOOL)busy {
    _busy = busy;
    self.actionButton.enabled = !busy;
    self.actionButton.alpha = busy ? 0.6 : 1.0;
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    [self onActivate];
    return YES;
}

- (void)onActivate {
    if (self.busy) return;
    NSString *card = [self.cardField.text stringByTrimmingCharactersInSet:
                      [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (card.length == 0) { [self refreshStatus:@"请先输入卡密" error:YES]; return; }

    [self.cardField resignFirstResponder];
    [self setBusy:YES];
    [self refreshStatus:@"正在验证…" error:NO];

    __weak AXGateViewController *weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *token = nil, *expire = nil, *err = nil;
        err = AXCheckCard(card, &token, &expire);
        dispatch_async(dispatch_get_main_queue(), ^{
            AXGateViewController *self_ = weakSelf;
            if (!self_) return;
            [self_ setBusy:NO];
            if (err) {
                [self_ refreshStatus:err error:YES];
                return;
            }
            AXSaveRecord(card, token, expire);
            NSString *msg = expire.length
                ? [NSString stringWithFormat:@"激活成功，到期 %@", expire]
                : @"激活成功，永久有效";
            [self_ refreshStatus:msg error:NO];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.6 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ AXUnlock(); });
        });
    });
}

- (void)onUnbind {
    if (self.busy) return;
    NSString *card = [self.cardField.text stringByTrimmingCharactersInSet:
                      [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSDictionary *rec = AXRecord();
    if (!card.length) card = rec[@"card"] ?: @"";
    if (!card.length) { [self refreshStatus:@"请先输入卡密再解绑" error:YES]; return; }

    [self setBusy:YES];
    [self refreshStatus:@"正在解绑…" error:NO];
    __weak AXGateViewController *weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *err = AXUnbind(card, rec[@"token"] ?: @"");
        dispatch_async(dispatch_get_main_queue(), ^{
            AXGateViewController *self_ = weakSelf;
            if (!self_) return;
            [self_ setBusy:NO];
            if (err) [self_ refreshStatus:err error:YES];
            else {
                AXClearRecord();
                [self_ refreshStatus:@"已解绑，可使用该卡密重新激活" error:NO];
            }
        });
    });
}

@end

// ---------------------------------------------------------------------------
// 窗口控制
// ---------------------------------------------------------------------------
static UIWindowScene *AXActiveScene(void) {
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:[UIWindowScene class]]) return (UIWindowScene *)s;
    }
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if ([s isKindOfClass:[UIWindowScene class]]) return (UIWindowScene *)s;
    }
    return nil;
}

void AXUnlock(void) {
    gUnlocked = YES;
    [gReassertTimer invalidate];
    gReassertTimer = nil;
    UIWindow *w = gGateWindow;
    gGateWindow = nil;
    [UIView animateWithDuration:0.25 animations:^{ w.alpha = 0; }
                     completion:^(BOOL finished) {
        w.hidden = YES;
        [w resignKeyWindow];
    }];
    // 进 App 后再看有没有需要展示的服务端公告
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ AXShowNoticeIfNeeded(); });
}

static void AXReassert(void) {
    if (gUnlocked || !gGateWindow) return;
    if (!gGateWindow.isKeyWindow) [gGateWindow makeKeyAndVisible];
    gGateWindow.hidden = NO;
    gGateWindow.alpha = 1.0;
}

static void AXShowGate(void) {
    if (gGateWindow || gUnlocked) return;

    UIWindowScene *scene = AXActiveScene();
    if (scene) gGateWindow = [[UIWindow alloc] initWithWindowScene:scene];
    else        gGateWindow = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];

    gGateWindow.frame = [UIScreen mainScreen].bounds;
    gGateWindow.windowLevel = UIWindowLevelAlert + 100;
    gGateWindow.backgroundColor = [UIColor blackColor];
    gGateWindow.rootViewController = [[AXGateViewController alloc] init];
    gGateWindow.hidden = NO;
    [gGateWindow makeKeyAndVisible];

    if (!gReassertTimer) {
        gReassertTimer = [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES
                                                           block:^(NSTimer *tm) { AXReassert(); }];
    }
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------
static void AXBoot(void) {
    // 全部网络工作在后台线程完成，主线程只负责弹窗，避免 watchdog 杀进程
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        AXFetchAppInfo();

        BOOL unlocked = NO;
        NSDictionary *rec = AXRecord();
        NSString *card = rec[@"card"];
        if (card.length) {
            NSString *token = nil, *expire = nil;
            NSString *err = AXCheckCard(card, &token, &expire);
            if (!err) {
                AXSaveRecord(card, token, expire);
                unlocked = YES;
            } else {
                BOOL netErr = [err containsString:@"网络"] || [err containsString:@"服务器"];
                if (netErr) {
                    // 断网：只要服务端给的到期时间还没到，就允许离线使用（与原版 deadline 逻辑一致）
                    NSDate *exp = AXParseExpire(rec[@"expire"]);
                    if (exp && [[NSDate date] compare:exp] == NSOrderedAscending) {
                        unlocked = YES;
                    } else if (AXGrace() > 0) {
                        double last = [rec[@"verifiedAt"] doubleValue];
                        double age = [[NSDate date] timeIntervalSince1970] - last;
                        if (last > 0 && age < AXGrace() * 86400.0) unlocked = YES;
                    }
                }
            }
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            if (unlocked) {
                gUnlocked = YES;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{ AXShowNoticeIfNeeded(); });
                return;
            }
            AXShowGate();
        });
    });
}

%ctor {
    @autoreleasepool {
        if (!AXAppID().length || !AXAppKey().length) {
            NSLog(@"[AXGate] 缺少 XYAppID / XYAppKey，门禁不生效");
            gUnlocked = YES;
            return;
        }
        NSLog(@"[AXGate] loaded appid=%@ host=%@:%ld", AXAppID(), AXHost(), (long)AXPort());
        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidFinishLaunchingNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:^(NSNotification *note) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ AXBoot(); });
        }];
    }
}

# AXGate —— 对接 XY验证 的 iOS 卡密门禁 dylib

给已解密的 iOS App 注入一个全屏卡密门禁，卡密由 **XY验证（网络验证系统）** 后台生成和校验。
支持平台：`120.79.202.10`（XY验证），或任何同协议部署。

产出 **arm64 + arm64e 双架构 dylib**，可注入 arm64e 主程序（iOS 14+，含 iPhone 13 / A15 及以上）。

---

## 一、协议（已实测确认）

`appkey` 参与 MD5 签名，三个接口：

```
GET /api/app/get_app_info?appid={appid}&timestamp={ts}&signature={sign}
    sign = md5("appid={appid}&timestamp={ts}&key={appkey}")

GET /api/card_app/check?appid={appid}&machine_code={mc}&card={card}&timestamp={ts}&signature={sign}
    sign = md5("appid={appid}&machine_code={mc}&card={card}&timestamp={ts}&key={appkey}")

GET /api/card_app/self_service_unbinding?appid={appid}&machine_code={mc}&card={card}&timestamp={ts}&signature={sign}[&user_token={token}]
    sign 同上
```

返回：`code == 1` 为成功，`data` 是 JSON 字符串（内含 `cardInfo.expireTimeStr`、`remarks`、`token`）；
失败时 `message` 为可直接展示的中文提示（例如 `10043 卡密不存在`）。

自检脚本 `../xy_probe.py` 可以拿你自己的 appid/appkey 跑一遍，确认服务端与签名一致。

---

## 二、编译（不需要 Mac）

1. 新建 GitHub 仓库（Private 也可以），把本目录全部文件推上去；
2. 仓库 → **Actions** → `build-dylib` → **Run workflow**；
3. 2~3 分钟后在 Artifacts 下载 `AXGate-dylib`，里面是 `.theos/obj/**/AXGate.dylib`（fat，含 arm64e）。

GitHub 的 macOS runner 自带 Xcode，Theos 按 `ARCHS = arm64 arm64e` 编译。

---

## 三、注入（由发布者完成，用户无感）

把产物 `AXGate.dylib` 放进 `Payload/<App>.app/Frameworks/`，然后：

1. 主程序 Mach-O 增加一条加载命令
   `LC_LOAD_DYLIB` → `@executable_path/Frameworks/AXGate.dylib`
2. `Info.plist` 增加：

| 键 | 说明 |
|---|---|
| `XYAppID` | 平台后台创建应用后的 appid（**必填**） |
| `XYAppKey` | 该应用的 appkey（**必填**） |
| `XYHost` | 服务器地址，默认 `120.79.202.10` |
| `XYPort` | 端口，默认 `80`（正式商用建议改自己的 HTTPS 域名） |
| `XYTitle` | 弹窗标题，服务端 `ui_config.title` 优先 |
| `XYGrace` | 断网宽限天数，默认 `0`（断网即拦） |

3. 重新签名打包（Sideloadly / zsign 均可；免费 Apple ID 7 天到期需重签）。

缺 `XYAppID` / `XYAppKey` 时 dylib 自动放行，不会把 App 锁死——便于先验证注入是否成功。

---

## 四、门禁行为

- 启动 0.25s 后拉一次 `get_app_info`，把服务端配置的标题、输入框提示、公告显示出来；
- 本地有卡密记录 → 后台静默 `check` 一次：
  - 通过 → 直接进 App，用户无感；
  - 过期 / 换机 / 卡密被删 → 弹门禁并显示服务端原文；
  - 断网 → 按 `XYGrace` 兜底（默认直接拦）；
- 没有记录 → 弹全屏门禁：输入卡密 → `check` → 成功写本地记录并淡出；
- 门禁窗口 `windowLevel = Alert + 100`，每 0.5 秒重申 key window，盖住底层任何界面（包括 App 自带的提示框）；
- 「换机了？自助解绑」按钮调用 `self_service_unbinding`，清空本地记录后可换机重新激活。

## 五、卡密怎么发

卡密在 **XY验证后台**生成，不是 dylib 生成：

1. 注册/登录平台 → 创建应用 → 拿到 `appid` + `appkey`；
2. 后台「卡密管理」批量生成（卡密结构由后台配置，例如前缀 `XY-` + 9 位）；
3. 设置有效期（天卡/月卡/年卡/永久）、绑定机器数、是否允许自助解绑；
4. 把卡密发给买家，买家在 App 门禁里输入即激活。

## 六、与原版 SQGate.dylib 的功能对照

| 能力 | 原版 SQGate | 本工程 |
|---|---|---|
| 卡密校验接口 | `/api/card_app/check` | 同接口、同签名（已实测） |
| 服务端 UI 配置 | `ui_config.title/placeholder/right_text` | 同 |
| 公告 | 独立弹窗 | 内容变化时弹一次 |
| 机器码绑定 | `identifierForVendor` | 同 |
| 到期失效 | `expireTimeStr` + 本地 deadline | 解析 `expireTimeStr`，断网可用到到期 |
| 断网兜底 | `sqgate_deadline_ms` | 到期时间 + 可选 `XYGrace` |
| 自助解绑 | `/api/card_app/self_service_unbinding` | 同 |
| 激活状态存储 | Keychain + UserDefaults | Keychain(`ThisDeviceOnly`) + UserDefaults 兜底 |
| 门禁窗口 | `UIWindowLevelAlert` | `Alert + 100` |
| 切前台重新确认 | 监听 Scene/App 生命周期 | 每 0.5 秒重申 key window（更强） |
| 独立粘贴按钮 | 有（`left_action=paste`） | 有（输入框左侧「粘贴」） |
| 键盘避让 | 监听键盘通知调整布局 | 同（界面整体上推） |
| 环境/越狱检测、HUD 菜单 | AX 模块自带 | 不做，只做校验与门禁 |

## 七、注意

- 服务端是 **HTTP**，正式卖建议换成你自己的域名 + HTTPS；
- `identifierForVendor` 在 App 全删重装后会变，属正常现象，后台可解绑；
- 本 dylib 只做校验与 UI，不修改目标 App 的任何业务逻辑。

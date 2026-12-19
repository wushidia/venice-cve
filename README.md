# GhostLock — 小米 18（venice）适配

本仓库为针对小米18的CVE提权仓库。

## 适用环境

默认漏洞后端针对以下设备与内核：

| 项目 | 值 |
| --- | --- |
| 设备 | 小米 18（venice） |
| 内核 | `6.18.21-android17-5-g805aa6adea19-abogki576585092-4k` |
| 架构 | ARM64 / `arm64-v8a` |
| 页大小 | 4 KiB |
| KernelSU KMI | `android17-6.18` |
| Android minSdk | 30 |
| Android targetSdk | 37 |

## 工程结构

```text
.
├── app/                     Android UI、Shizuku、资源、profiles 和测试
├── profile-core/            HOCON 与 native profile 处理模块
├── src/                     C++ native 源码、Makefile 和测试
├── tools/
│   ├── extract_rs/          Rust extractor、Cargo.lock 和示例工具
│   └── ...                  其他源码工具
├── third_party/
│   ├── cve-2026-64560/      64560 payload 源码和构建脚本
│   └── cve-2026-98260/      Venice 98260 payload 源码和构建脚本
├── build.gradle.kts         native / Rust Gradle 构建任务
├── settings.gradle.kts
├── gradle.properties
└── LICENSE
```

## 构建要求

已验证的主要工具版本：

- JDK 21
- Gradle 9.7.1
- Android SDK，支持 compileSdk 37.2
- Android NDK 28.2
- Rust stable，并安装 `aarch64-linux-android` target
- GNU Make 和常见 Linux 构建工具

仓库不包含二进制 Gradle wrapper JAR，因此使用系统安装的 `gradle` 命令。

配置 Android SDK 和 NDK：

```bash
export ANDROID_HOME=/path/to/android-sdk
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"

rustup target add aarch64-linux-android
```

请将路径替换为实际安装位置

## 从源码构建 APK

### 1. 生成 payload assets

两套 payload 都必须从各自源码生成：

```bash
./third_party/cve-2026-64560/build.sh
./third_party/cve-2026-98260/build.sh
```

脚本使用 `ANDROID_NDK_HOME` 或 `ANDROID_NDK_ROOT` 查找编译器，输出到：

```text
app/src/main/assets/cve64560/
app/src/main/assets/cve98260/
```

### 2. 构建 Xiaomi 18 ARM64 release

```bash
gradle --no-daemon \
  -PGHOSTLOCK_ABIS=arm64-v8a \
  :app:assembleRelease
```

**Xiaomi 18 构建必须指定 `-PGHOSTLOCK_ABIS=arm64-v8a`。**

Gradle 会继续从源码构建：

- C++ `ghostlock` native 可执行组件；
- Rust `ghostlock-extract` 组件；
- Android Kotlin/Java、资源、R8 和 release APK。

构建输出：

```text
build/app/outputs/apk/release/GhostLock-v1.7(93)-arm64-v8a-release.apk
```

可检查产物：

```bash
unzip -t build/app/outputs/apk/release/GhostLock-v1.7\(93\)-arm64-v8a-release.apk
sha256sum build/app/outputs/apk/release/GhostLock-v1.7\(93\)-arm64-v8a-release.apk
```

### 同时构建多个 ABI

仅在确实需要其他 ABI 时使用，例如：

```bash
rustup target add armv7-linux-androideabi
gradle --no-daemon \
  -PGHOSTLOCK_ABIS=armeabi-v7a,arm64-v8a \
  :app:assembleRelease
```

## 签名配置

可通过环境变量配置自己的 release 签名：

```bash
export KEYSTORE_PATH=/path/to/your-release.jks
export KEY_ALIAS='your-key-alias'
read -rsp 'Keystore password: ' KEYSTORE_PASS; export KEYSTORE_PASS; echo
read -rsp 'Key password: ' KEY_PASSWORD; export KEY_PASSWORD; echo

gradle --no-daemon \
  -PGHOSTLOCK_ABIS=arm64-v8a \
  :app:assembleRelease
```

## 运行日志

载荷日志位于：

```text
/data/local/tmp/ghostlock-app/cve98260/cve-2026-98260.log
```

日志出现以下标志表示 KernelSU late-load 阶段成功：

```text
KSU_LOADED
```

## 验证结果

```bash
adb shell grep -w kernelsu /proc/modules
adb shell /system/bin/su -c 'id; cat /proc/self/attr/current'
```

成功时应看到：

- `/proc/modules` 中存在 `kernelsu ... Live`；
- `id` 输出包含 `uid=0(root)`；
- SELinux context 为 `u:r:ksu:s0`。

KernelSU 模块仅对本次开机有效，重启后需要重新执行。

## 失败处理与风险

- 内核竞争不保证每次立即成功。失败时 payload 可能主动 park，并持有 zombie、fake cred 页或其他内核资源。
- **不要 kill、pkill、timeout 或强制终止已 park 的 payload，也不要让其 zombie 被回收。** 清理 stale timer node 可能触发内核 panic。
- 失败后请直接重启设备清理状态，再进行下一次尝试。
- `fake` 模式成功后父进程仍保持 park 以持有相关页面，这是当前实现的预期行为。
- 只在自己拥有或明确获准测试的设备上操作，并提前备份重要数据。

## 开发验证

常用检查命令：

```bash
gradle --no-daemon :app:testDebugUnitTest
make -C src native-host-tests
```

## 致谢

本工程基于以下公开项目及其相关适配：

- [YuKongA/ghostlock-app](https://github.com/YuKongA/ghostlock-app)
- [zjns/CVE-2026-98260](https://github.com/zjns/CVE-2026-98260)
- [woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260)
- [quyicheng03-boop/xiaomi15-dada-cve-2026-64560](https://github.com/quyicheng03-boop/xiaomi15-dada-cve-2026-64560)

第三方组件的许可证和 NOTICE 保留在相应源码目录中。

## 免责声明

本项目仅用于安全研究、代码审计和自有设备测试。使用者应遵守当地法律法规，并自行承担构建和运行内核利用代码造成的风险。请勿在未获授权的设备或环境中使用。

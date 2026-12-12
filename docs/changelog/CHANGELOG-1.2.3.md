# 1.2.3（2026-12-04）

## 新增

- **安装时检测 root 方案（KernelSU / APatch / Magisk）**：`customize.sh` 按 `$KSU` / `$APATCH` / `$MAGISK_VER_CODE`（另有目录与 `magisk` 命令兜底）判断，检测结果写 `/data/adb/nora_adblock/root_manager`。
- **Magisk 下自动安装面板**：Magisk 本身没有面板入口，面板要靠 KSU WebUI 才能打开。本版随包附带 KSU WebUI（`io.github.a13e300.ksuwebui`，5ec1cff v1.0，`module/webui.apk`），Magisk 安装时若手机里没有它就自动 `pm install`；装不上（SELinux 等）会明说，手动安装地址：https://github.com/5ec1cff/KsuWebUIStandalone/releases 。装好后打开 KSU WebUI 点本模块即可打开面板。
- **Action 按钮打开面板**：新增 `module/action.sh`，Magisk 里点模块的 Action 按钮就拉起 KSU WebUI 打开本面板（没装就先装随包的 APK 再打开）；KSU / APatch 下点它会提示用管理器自带的面板入口。
- 面板无桥提示改成通用说法：KernelSU / APatch 用管理器打开，Magisk 用 KSU WebUI 或 MMRL 打开。

## 说明

- `webui.apk` 是第三方开源应用（5ec1cff/KsuWebUIStandalone v1.0），只随 Release 包附带，不进 Git 仓库（快照推送不收二进制）；打 Release 包前需先把它放到 `module/webui.apk`。若包里没有它，Magisk 安装时只提示手动安装地址，不报错。
- KSU / APatch 用户不受影响，面板入口不变。

## 版本

- module.prop：version=1.2.3，versionCode=23；daemonVersion 1.2.3（仅版本号同步，无功能改动）。
- 安装包：`广告拦截-1.2.3.zip`，27 个文件（新增 action.sh、webui.apk）。

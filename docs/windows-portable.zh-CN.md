# GrantTrace 3.0.0 Windows 便携包

[English](windows-portable.md) · [返回项目首页](../README.zh-CN.md)

分发文件为 `GrantTrace-v3.0.0-Windows-x64.zip`。用户解压整个 ZIP 后双击
`Start-Demo.bat` 即可运行内置 demo，无需安装 Python 或修改系统 PATH。
程序版本为 `GrantTrace 3.0.0`，提供 `init`、`validate`、`plan`、`scan`、`diff`、`demo` 命令，包含默认英文 HTML 报告（支持 `--report-lang zh-CN`）、默认只读分类（`WRITE` / `READ` / `UNKNOWN`）、调用方凭据隔离、
收紧后的拒绝证据标准、离线报告对比 `granttrace.exe diff` 以及可选的 CI 安全回归门禁
（`--fail-on-*`），见 [对比两次扫描](advanced.zh-CN.md#对比两次扫描granttrace-diff)、
[CI 安全回归门禁](ci-gate.zh-CN.md) 与 [CHANGELOG](../CHANGELOG.md)。
推荐 Windows 10 / 11（64 位）。启动器自动打开 HTML 并打印确切路径；报告保存在
解压目录的 `granttrace-demo/session-*/run-*/`，每次运行使用新的目录。

普通用户从官方 [最新 Release](https://github.com/ysc070528/granttrace/releases/latest)
下载页面实际提供的 Windows ZIP 和 `SHA256SUMS.txt`，解压运行前使用 `Get-FileHash -Algorithm SHA256`
核对 ZIP 与校验文件中的记录。下文的构建工作流只上传 Actions artifact，
不自动修改 tag / Release 或上传 PyPI；Release 附件由维护者从发布提交对应的 artifact 中取出并核对后上传。

测试自己的 API：在解压目录打开终端，运行 `granttrace.exe init --spec your-openapi.yaml config.local.json`，再按 [配置指南](configuration.zh-CN.md#推荐首次接入流程) 继续。

## 本地构建

构建环境固定为 **CPython 3.14.5 / PyInstaller 6.22.3（Windows x64）**。
使用独立虚拟环境，从仓库根目录执行；创建环境后先核对 Python 版本。
采用 PyInstaller
one-folder 构建，关闭 UPX；ZIP 包含可执行文件、依赖、demo 资源和启动器，
运行时保留解压目录结构。

```powershell
py -3.14 -m venv dist/windows-build-env
.\dist\windows-build-env\Scripts\python.exe --version
.\dist\windows-build-env\Scripts\python.exe -m pip install -r packaging/windows/requirements-build.txt
.\dist\windows-build-env\Scripts\python.exe -m pip install --no-build-isolation --no-deps .
.\dist\windows-build-env\Scripts\python.exe scripts/build_windows_portable.py
$version = .\dist\windows-build-env\Scripts\python.exe scripts/source_version.py
.\dist\windows-build-env\Scripts\python.exe scripts/verify_windows_portable.py --zip "dist/GrantTrace-v$version-Windows-x64.zip" --output dist/windows-portable-verification.json
```

版本号只在 `pyproject.toml` 和 `granttrace/_version.py` 中声明，两者必须一致。
`scripts/source_version.py` 读取并核对这两处；构建脚本、验证脚本、CI 工作流的 ZIP 与 artifact 名称，
以及包内 `README.txt` 和 `Start-Demo.bat` 显示的版本都由它得出，升级版本时无需逐处修改。

最终交付文件为：

- `dist/GrantTrace-v<版本>-Windows-x64.zip`
- `dist/SHA256SUMS.txt`：记录 ZIP 的 SHA-256。
- `dist/windows-portable-build.json`：记录源码 commit、工具版本、EXE / ZIP 大小与哈希。
- `dist/windows-portable-verification.json`：记录实际验证结果，供维护者复核。

验证时使用 ZIP 解压后的程序，确认 `--version` 输出 `GrantTrace 3.0.0`，
`--help` 可用，内置 demo 能生成 HTML / JSON 报告，关闭本机服务并完整恢复数据；
`diff` 能比较两次 demo 报告，门禁按条件返回退出码 0、1、2、3，来自报告的工作流命令标记在输出中被转义。
每次重新构建后，维护者仍应在含空格和中文的目录人工双击 `Start-Demo.bat`，确认正常完成且报告可以打开。
自动验证会实际将 ZIP 解压到仓库外的空格、中文路径，从空目录启动程序；
子进程 PATH 仅保留 Windows 系统目录，并清除 Python / 虚拟环境变量。
还核对只读 demo 无 PATCH、YAML 离线计划（`granttrace.exe plan`）0 请求、独立 TCP 端口关闭和可查询的包内进程无残留。
CI 为避免打开浏览器设置 `GRANTTRACE_DEMO_NO_OPEN=1`；正常双击仍默认打开 HTML。
暂停保留，自动验证只通过标准输入模拟按键，不隐藏程序或关闭安全软件。

## GitHub Actions 构建产物与独立验收

1. 在 PR 的 Checks 或仓库 Actions 中打开 **GrantTrace Windows portable**
   工作流（`windows-package.yml`），
   核对运行对应的 commit SHA，等待该次运行成功。
2. 下载 **GrantTrace-v<版本>-Windows-x64** artifact，解开外层 artifact ZIP，取出内部的
   `GrantTrace-v<版本>-Windows-x64.zip`、`SHA256SUMS.txt` 和验证 JSON。
3. 用 `Get-FileHash -Algorithm SHA256` 核对分发 ZIP 与 `SHA256SUMS.txt`，
   阅读验证 JSON，再将分发 ZIP 完整解压到新的测试目录。
4. 在没有安装 Python 的 Windows x64 环境双击 `Start-Demo.bat`，
   核对版本、报告、服务关闭和数据恢复；记录操作系统、commit 和结果。

这些步骤用于维护者验证构建产物，不会替换已经提供的 Release 附件。

构建与验收结果记录在 [VERIFICATION.md](../VERIFICATION.md)。自 2.6.0 起各版本的发布准备均在 Linux 上进行，
没有本地 Windows 构建；便携包由 Windows x64 portable CI 在发布提交上构建并自动验收，
Release 附件取自该次运行的 artifact。2.5.3 的历史本地准备输出曾位于 `dist/v2.5.3-windows/`。
自动 smoke 通过 `GRANTTRACE_DEMO_NO_OPEN=1`
抑制浏览器，并经标准输入确认启动器暂停，不代表人工双击、浏览器视觉验收或干净 Windows 实测。
PR #29 的历史默认启动器验证保留在 [验证历史](history/release-verification-history.md)。
后续提交须核对各自实际 HEAD，以对应 artifact 和构建 / 验证 JSON 为准。

## 已记录的验收与边界

- **v2.8.0 发布提交验证（2026-12-02）：** 官方 `GrantTrace-v2.8.0-Windows-x64.zip` 在 Windows Server 2025 CI 与本地 Windows x64 主机上均通过 `scripts/verify_windows_portable.py` 完整核验——解压至仓库外含空格与中文字符的目录、剔除子进程 `PATH` 中的 Python 环境后，主动与 `--read-only` demo、YAML `--dry-run`、`diff` 安全门禁（退出码 0/1/2/3）、工作流命令转义及 `Start-Demo.bat` 全部通过且无残留进程，详见 [VERIFICATION.md](../VERIFICATION.md#v280-release-and-post-release-verification---2026-12-02)。
- **历史人工双击与 PATH 隔离记录（v2.5.3，2026-10-22）：** 根据 [2026-10-22 发布后验收记录](../VERIFICATION.md#v253-发布后验收记录2026-10-22)，官方 Windows ZIP 的实际 SHA256 已与官方校验值核对一致；从该 ZIP 解压运行 `Start-Demo.bat` 成功生成并打开 HTML 报告，且在 Windows 10 Home China 上将会话 PATH 临时限制为 `%SystemRoot%\System32;%SystemRoot%` 后，版本输出、Demo 运行、回滚验证、模拟数据库恢复及本地服务关闭均通过。
- **验收边界：** **从未安装过开发环境的全新裸机 Windows 手工双击验收仍建议在重大分发变更后单独复核；本机 PATH 隔离测试不等同于干净裸机测试。**

EXE 未签名，下载后可能出现 SmartScreen 或安全软件提示；不保证所有产品均无误报。
普通用户只从官方 GitHub Release 下载并核对 `SHA256SUMS.txt`；不关闭或绕过安全软件。

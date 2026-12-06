GrantTrace v@GRANTTRACE_VERSION@
=================

First run:
1. Extract the whole ZIP.
2. Double-click Start-Demo.bat.
3. Wait for the demo to finish and read the HTML report that opens.

No Python or other dependency is needed.
If the report does not open, double-click the HTML file named in the window.

If Windows shows a security warning, check that the ZIP comes from the official
GrantTrace project. This portable program is not code-signed; verify it against
the SHA256SUMS.txt published with the release.

To test your own API, open a terminal in this folder and run:
  granttrace.exe init --spec your-openapi.yaml config.local.json
  granttrace.exe --help

第一次使用：
1. 请先完整解压 ZIP。
2. 双击 Start-Demo.bat。
3. 等待 Demo 完成，查看自动打开的 HTML 报告。

无需安装 Python 或其他依赖。
若报告未自动打开，请双击窗口中显示的 HTML 文件。

如果 Windows 提示安全警告，请确认 ZIP 来自官方 GrantTrace 项目。
这是未签名的便携程序，请核对项目提供的 SHA256SUMS.txt。

测试自己的 API：在本目录打开终端，运行
  granttrace.exe init --spec your-openapi.yaml config.local.json
  granttrace.exe --help

Releases / 官方发布页：
https://github.com/ysc070528/granttrace/releases
Project / 项目主页：
https://github.com/ysc070528/granttrace

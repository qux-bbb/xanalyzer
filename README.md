# xanalyzer

[English](README-en.md)  

简单分析文件和 url。Rust 实现，单个可执行文件，不需要 Python，也不需要 libmagic。  

1. 文件
    - md5/sha256
    - 文件类型
    - 文件大小
    - 字符串扫描
    - PE文件
        - PE大小
        - 编译时间
        - pdb路径
        - 版本信息
        - 证书验证
        - 节区名称
        - DLL名称
        - EXE导入表检查
        - 查壳
        - 资源段扫描
    - ELF文件
        - ELF大小
        - 查壳
    - JPG文件
        - 结尾是否异常
    - 建议使用的工具
2. url(website)
    - 域名解析ip
    - 获取robots.txt文件
    - 站内链接扫描(--deep)
    - 站内子域名扫描(--deep)

## 安装

从 [Releases](https://github.com/qux-bbb/xanalyzer/releases) 下载对应的产物。

- **Windows**：下载 `xanalyzer-setup-<version>.exe`。安装需要管理员权限，启动时会请求
  UAC，并为所有用户安装到 `Program Files`。向导顺序为 选择语言 → 目标位置 → 附加任务
  → 安装 → 完成。可勾选“加入 PATH”（默认勾选，写入系统 PATH）。从旧版本（按用户安装）
  升级时请先卸载旧版本；安装程序也会从当前用户 PATH 中移除旧条目。`xa` 是指向同一份
  文件的硬链接，不额外占用磁盘。安装包未签名，首次运行会有 SmartScreen 提示。
- **Debian / Ubuntu**：`sudo apt install ./xanalyzer_<version>_amd64.deb`，
  `xa` 是 `/usr/bin/xanalyzer` 的符号链接。
- **其它平台**：下载对应的 zip / tar.gz 解压后放到 PATH；zip 里的 `xa` 是
  `xa.cmd`（内容为 `@xanalyzer %*`），tar.gz 里是符号链接。

## 使用帮助
```r
usage: xanalyzer [-h] (-f FILE [FILE ...] | -u URL | --version) [-s] [--deep]
                 [--minstrlen MINSTRLEN] [--max-file-size BYTES] [--max-files NUM]
                 [--max-depth NUM] [--max-pages NUM] [--crawl-depth NUM]
                 [--max-queue NUM] [--max-total-bytes BYTES]

Process some files and urls. 'xa' can be used instead of 'xanalyzer'

optional arguments:
  -h, --help            show this help message and exit
  -f FILE [FILE ...], --file FILE [FILE ...]
                        analyze one or more files, can be a folder path
  -u URL, --url URL     analyze the url
  --version             print version info
  -s, --save            save log and data
  --deep                analyze deeply
  --minstrlen MINSTRLEN
                        minimum length of the string to be extracted, default
                        4, not less than 2
  --max-file-size BYTES
                        skip files larger than this, default 512M, 0 means no
                        limit
  --max-files NUM       stop after this many files, default 10000, 0 means no
                        limit
  --max-depth NUM       stop descending after this many folder levels, default
                        32, 0 means no limit
  --max-pages NUM       deep scan: stop after this many pages, default 100
  --crawl-depth NUM     deep scan: follow links at most this many hops, default
                        3
  --max-queue NUM       deep scan: queue at most this many urls, default 1000,
                        0 means no limit
  --max-total-bytes BYTES
                        deep scan: stop after downloading this much, default
                        64M, 0 means no limit
```

## 使用示例
```r
xanalyzer -f hello.exe
xanalyzer -u "https://www.baidu.com/s?wd=hello"
xa -f hello.exe
```

## 从源码构建
```r
git clone https://github.com/qux-bbb/xanalyzer
cd xanalyzer/rust/xanalyzer
cargo build --release
./target/release/xanalyzer -f hello.exe
```

## 与原 Python 版的差异

- **文件类型描述文本**由内置的 file(1) 规则库（Rust 实现）生成，措辞与 libmagic
  不同，例如 `PE32+ executable for MS Windows 6.00 (console), x86-64, 7 sections`。
  扩展名、判定、工具推荐与分派逻辑保持一致。
- **证书验签**改为摘要 + RSA 校验，原先被 signify 误判为 `invalid` 的签名现在为
  `valid`。

尚未实现：终端颜色；macOS 产物目前只构建 arm64。

## Python 版（已弃用）

Python 实现（`xanalyzer/`、`setup.py`）自 1.3.0 起不再发布新版本，也不再维护。
代码暂时保留在仓库中，作为全语料对照测试的基准，后续版本会移除。
为了让对照结果保持可比，`requirements.txt` 里的依赖版本是冻结的，不跟随 Dependabot 更新。

需要旧版本时，仍可从 PyPI 安装历史版本：

```r
pip install pipx
pipx ensurepath
pipx install xanalyzer
```

<details>
<summary>旧版开发与打包（仅历史参考）</summary>

```r
git clone https://github.com/qux-bbb/xanalyzer
cd xanalyzer
python -m venv venv
# windws使用虚拟环境: .\venv\Scripts\activate
# linux使用虚拟环境: source venv/bin/activate
pip install -r requirements.txt
pip install -r requirements.my.txt
python setup.py develop
```
这样就可以用pycharm或vscode开发，之后调用main.py调试

打包前确保VERSION和CHANGELOG.md已更新，README、README-en已添加新功能说明，dist文件夹已清空：

```r
pip install -r requirements.txt
pip install -r requirements.my.txt
pytest
python -m build
```

将文件传到pypi(需要token)：

```r
python -m twine upload --repository pypi dist/*
# username: "__token__"
# password: "pypi-"开头的token字符串
```

</details>

## 其它
这个项目的有些功能可能会用到:  
https://github.com/mitre/multiscanner

参考链接:  
- python打包: https://www.jianshu.com/p/692bab7f8e07
- setuptools官方文档:  https://setuptools.readthedocs.io/en/latest/index.html
- PEiD查壳: https://github.com/erocarrera/pefile/blob/wiki/PEiDSignatures.md

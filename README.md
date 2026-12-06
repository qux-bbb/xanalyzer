# xanalyzer

[English](README-en.md)  

简单分析文件和url，python3下运行。  
python3.11.8测试可用。  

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
使用pipx安装：  
```r
# pipx: https://pypa.github.io/pipx/  
pip install pipx
pipx ensurepath
pipx install xanalyzer
# 还可以用来升级，但是不能检查新版本
pipx upgrade xanalyzer
```

如果系统是 Debian/Ubuntu，需要安装依赖：  
```r
sudo apt-get install libmagic1
```

## 使用帮助
```r
usage: xanalyzer [-h] (-f FILE [FILE ...] | -u URL | --version) [-s] [--deep]
                 [--minstrlen MINSTRLEN]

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
```

## 使用示例
```r
xanalyzer -f hello.exe
xanalyzer -u "https://www.baidu.com/s?wd=hello"
xa -f hello.exe
```

## 开发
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

## 打包发布
该步骤仅本人使用  

打包前确保VERSION和CHANGELOG.md已更新，README、README-en已添加新功能说明，dist文件夹已清空

安装依赖、通过测试项、打包：  
```r
# windws使用虚拟环境: .\venv\Scripts\activate
# linux使用虚拟环境: source venv/bin/activate
pip install -r requirements.txt
pip install -r requirements.my.txt
pytest
python -m build
```

重新打开一个命令行，转到dist文件夹下本地安装，检查基本功能，举例：  
```r
pipx uninstall xanalyzer
pipx install ./xanalyzer-0.2.3.tar.gz
xanalyzer --version
xanalyzer -f ./xanalyzer-0.2.3.tar.gz
```

在github创建Release  
1. 标题为`xanalyzer <version>`，如: `xanalyzer v0.2.0`  
2. 内容基于CHANGELOG.md做一些修改
3. 将dist文件夹下所有文件传到Release页面  
然后发布即可  

将文件传到pypi(需要token)  
```r
python -m twine upload --repository pypi dist/*
# username: "__token__"
# password: "pypi-"开头的token字符串
```

## Rust 版本（实验，双轨发布）

`rust/xanalyzer` 是同一工具的纯 Rust 实现，分发为单个可执行文件，不需要 Python，
也不需要安装 libmagic。

### 安装

- **Windows**：下载 `xanalyzer-setup-<version>.exe`。安装时可选择界面语言，并可勾选
  “加入 PATH”（默认勾选；仅为我安装写入用户 PATH，为所有用户安装写入系统 PATH）。
  `xa` 是指向同一份文件的硬链接，不额外占用磁盘。安装包未签名，首次运行会有
  SmartScreen 提示。
- **Debian / Ubuntu**：`sudo apt install ./xanalyzer_<version>_amd64.deb`，
  `xa` 是 `/usr/bin/xanalyzer` 的符号链接。
- **其它平台**：下载对应的 zip / tar.gz 解压后放到 PATH；zip 里的 `xa` 是
  `xa.cmd`（内容为 `@xanalyzer %*`），tar.gz 里是符号链接。

### 从源码构建

```r
cd rust/xanalyzer
cargo build --release
./target/release/xanalyzer -f hello.exe
```

与原版的两处已知差异：

- **文件类型描述文本**由内置的 file(1) 规则库（Rust 实现）生成，措辞与 libmagic
  不同，例如 `PE32+ executable for MS Windows 6.00 (console), x86-64, 7 sections`。
  扩展名、判定、工具推荐与分派逻辑保持一致。
- **证书验签**改为摘要 + RSA 校验，原先被 signify 误判为 `invalid` 的签名现在为
  `valid`。

尚未实现：终端颜色；macOS 产物目前只构建 arm64。安装包与发布链路尚未在正式
release 中验证过（Windows 安装包使用 Inno Setup，Linux 使用 nfpm 生成 .deb）。

## 其它
这个项目的有些功能可能会用到:  
https://github.com/mitre/multiscanner  

参考链接:  
- python打包: https://www.jianshu.com/p/692bab7f8e07
- setuptools官方文档:  https://setuptools.readthedocs.io/en/latest/index.html
- PEiD查壳: https://github.com/erocarrera/pefile/blob/wiki/PEiDSignatures.md

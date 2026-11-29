"""ELF 字段提取，纯函数：真实 ELF 大小，以及两条查壳规则。

`elf_size` 对应 ElfAnalyzer.get_elf_size，`elf_packer` 对应 get_packer_result。
"""
import io
import re

from elftools.elf.elffile import ELFFile


def elf_size(content):
    """计算真实ELF大小"""
    elf_file = ELFFile(io.BytesIO(content))
    return elf_file.header.e_shoff + elf_file.header.e_shentsize * elf_file.header.e_shnum


def elf_packer(content):
    """查壳，返回包名列表或 None"""
    # Check Shc
    if b"E: neither argv[0] nor $_ works." in content:
        return ["Shc, Shell script compiler, https://github.com/neurobin/shc"]

    # Check UPX
    if b"$Info: This file is packed with the UPX executable packer" in content:
        upx_ver_s = re.search(rb"\$Id: (UPX .+?) Copyright", content)
        if upx_ver_s:
            return [upx_ver_s.group(1).decode()]
        return ["UPX unknown version"]

    return None

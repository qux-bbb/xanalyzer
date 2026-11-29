"""纯函数式的字节扫描实现，不依赖文件路径、全局状态或第三方库。

file.py 中的 FileAnalyzer 只做一层委托，便于单独测试和移植到其他语言。
行为与从 FileAnalyzer 中抽出的原实现完全一致。
"""
import re

# Windows 风格大小展示的单位表
_SIZE_UNITS = ["字节", "KB", "MB", "GB", "TB", "PB", "EB", "ZB"]


def _minstr_bytes(minstrlen):
    return str(minstrlen).encode()


def find_strs(content, minstrlen=4):
    """可打印 ASCII 字符串，连续长度不小于 minstrlen"""
    return re.findall(rb"[\x20-\x7e]{" + _minstr_bytes(minstrlen) + rb",}", content)


def find_wide_strs(content, minstrlen=4):
    """宽字符（UTF-16LE）形式的可打印字符串"""
    return re.findall(
        rb"(?:[\x20-\x7e]\x00){" + _minstr_bytes(minstrlen) + rb",}", content
    )


def find_special_strs(content):
    """疑似 base64 与 hex 字符串"""
    tmp_base64_strs = re.findall(rb"[A-Za-z0-9+/]{14,}={0,2}", content)
    possible_base64_strs = []
    for tmp_base64_str in tmp_base64_strs:
        # 过滤hex字符串
        if re.match(rb"(?:[A-Fa-f0-9]{2}){5,}", tmp_base64_str):
            continue
        possible_base64_strs.append(tmp_base64_str)
    hex_strs = re.findall(rb"(?:[A-Fa-f0-9]{2}){5,}", content)
    return possible_base64_strs + hex_strs


def find_special_wide_strs(content):
    """宽字符形式的疑似 base64 与 hex 字符串"""
    tmp_base64_strs = re.findall(
        rb"(?:[A-Za-z0-9+/]\x00){14,}(?:=\x00){0,2}",
        content,
    )
    possible_base64_strs = []
    for tmp_base64_str in tmp_base64_strs:
        # 过滤hex字符串
        if re.match(rb"(?:(?:[A-Fa-f0-9]\x00){2}){5,}", tmp_base64_str):
            continue
        possible_base64_strs.append(tmp_base64_str)
    hex_strs = re.findall(rb"(?:(?:[A-Fa-f0-9]\x00){2}){5,}", content)
    return possible_base64_strs + hex_strs


def windows_style_file_size(tmp_size):
    """得到windows风格的文件大小展示

    参考: https://stackoverflow.com/a/1094933/7164926
    [0, 1024字节): 直接展示size
    [1024字节, 1000YB):
        如果整数位数大于3，则以下一单位计数；
        如果整数位数为3，保留整数位置，有小数则略去；
        如果整数位数小于3，以小数展示
            小数展示规则：整数位数和小数位数加起来共3位显示(不包括小数点)，后面数字略去
    [1000YB, +): 直接展示size
    """
    if tmp_size == 0:
        return "0 字节"

    bytes_size = " ({} 字节)".format(format(tmp_size, ","))
    if tmp_size < 1024:
        return f"{tmp_size} 字节{bytes_size}"
    tmp_formatted_size = 0
    tmp_unit = ""
    for unit in _SIZE_UNITS:
        if abs(tmp_size) < 1000.0:
            tmp_formatted_size = tmp_size
            tmp_unit = unit
            break
        tmp_size /= 1024.0
    else:
        tmp_formatted_size = tmp_size
        tmp_unit = "YB"

    if tmp_unit == "YB" and tmp_formatted_size >= 1000:
        return f"{tmp_formatted_size} YB{bytes_size}"

    tmp_formatted_size = str(tmp_formatted_size)
    if "." in tmp_formatted_size[:3]:
        formatted_size = "{:0<4}".format(tmp_formatted_size[:4])
    else:
        formatted_size = tmp_formatted_size[:3]

    return f"{formatted_size} {tmp_unit}{bytes_size}"

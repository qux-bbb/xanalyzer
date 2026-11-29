"""查壳结果，纯函数：输入文件内容 + PEiD 库文本 + YARA 规则文本。

对应 PeAnalyzer.get_packer_result，行为一致：
1. 先查 PEiD 签名（仅入口点）；
2. 没有命中时再跑 YARA 规则；
3. 命中以 UPX 开头时，从文件里取 UPX 版本号；
4. 都没命中时检查 PyInstaller 特征。

库对象按文本缓存，和原实现的类级缓存一致。
"""
import re
from functools import lru_cache

import pefile
import peutils
import yara


@lru_cache(maxsize=4)
def _signature_db(peid_db_text):
    return peutils.SignatureDatabase(data=peid_db_text)


@lru_cache(maxsize=4)
def _rules(yara_source):
    return yara.compile(source=yara_source)


def packer_result(content, peid_db_text, yara_source):
    """返回包名列表或 None"""
    pe = pefile.PE(data=content)
    try:
        matches = _signature_db(peid_db_text).match(pe, ep_only=True)
    finally:
        pe.close()

    if not matches:
        yara_matches = _rules(yara_source).match(data=content)
        if yara_matches:
            matches = [yara_match.rule for yara_match in yara_matches]

    if matches:
        for i in range(len(matches)):
            if matches[i].startswith("UPX"):
                upx_ver_s = re.search(rb"(\d+\.\d+)\x00UPX!", content)
                if upx_ver_s:
                    matches[i] = f"UPX {upx_ver_s.group(1).decode()}"
                break
        return matches

    # Check PyInstaller
    if b"PyInstaller: FormatMessageW failed." in content:
        python_ver_info_s = re.search(rb"(python[0-9.]{2,4})\.dll", content)
        if python_ver_info_s:
            python_ver_info = python_ver_info_s.group(1).decode()
            return [f"PyInstaller, {python_ver_info}"]
        return ["PyInstaller, unknown python version"]

    return None

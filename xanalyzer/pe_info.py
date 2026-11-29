"""PE 字段提取，纯函数：输入文件内容，输出 xanalyzer 需要的字段。

逻辑逐行对应 file_process/pe.py 中与打印无关的部分（pe_size / compile_time /
pdb / dll_name / sections / imports / versioninfo），不读文件、不依赖全局状态。

`exts` 是 guess_type_and_ext 给出的扩展名列表：原实现只有在判定为 .dll 时才输出
导出名，这个判断被保留为显式参数，便于调用方以后改用 COFF 头的 DLL 标志。
"""
from datetime import datetime, timezone

import pefile

_SECURITY_INDEX = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]


def _pe_size(pe):
    """计算真实PE大小"""
    if not pe.sections:
        return None

    pe_size = 0

    # 考虑有证书的情况
    if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > _SECURITY_INDEX:
        security_entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[_SECURITY_INDEX]
        if security_entry.Size and security_entry.VirtualAddress:
            pe_size = security_entry.VirtualAddress + security_entry.Size

    if not pe_size:
        last_section = pe.sections[-1]
        pe_size = last_section.PointerToRawData + last_section.SizeOfRawData

    return pe_size


def _compile_time(pe):
    compile_time = datetime.fromtimestamp(
        pe.FILE_HEADER.TimeDateStamp, tz=timezone.utc
    )
    return compile_time.strftime("%Y-%m-%d %H:%M:%S UTC")


def _pdb_path(pe):
    for debug_entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        if hasattr(debug_entry.entry, "PdbFileName"):
            return debug_entry.entry.PdbFileName.strip(b"\x00").decode("utf8")
    return None


def _dll_name(pe, exts):
    if exts != [".dll"]:
        return None
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        return pe.DIRECTORY_ENTRY_EXPORT.name
    return None


def _sections(pe):
    return [section.Name.strip(b"\x00") for section in pe.sections]


def _imports(pe):
    imports = []
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return imports
    for entry_import in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = entry_import.dll.decode()
        dll_base_name = dll_name
        if dll_name.lower().endswith(".dll"):
            dll_base_name = dll_name[:-4]
        for the_api in entry_import.imports:
            # 有些文件的 the_api.name 为 None
            if hasattr(the_api, "name") and the_api.name:
                imports.append(f"{dll_base_name}.{the_api.name.decode()}")
    return imports


def _versioninfo(pe):
    """Get version info, 与 PeAnalyzer.get_versioninfo 一致（包括它的比较怪癖）"""
    versioninfo = []

    if not hasattr(pe, "VS_VERSIONINFO") and not hasattr(pe, "FileInfo"):
        return versioninfo

    for info_entry in pe.FileInfo:
        for entry in info_entry:
            try:
                if hasattr(entry, "StringTable"):
                    for st_entry in entry.StringTable:
                        for str_entry in st_entry.entries.items():
                            item = {
                                "name": str_entry[0].decode(),
                                "value": str_entry[1].decode(),
                            }
                            # 原实现此处是 str == bytes，永远不会成立；保留同样的行为
                            if item["name"] == b"Translation" and len(item["value"]) == 10:
                                item["value"] = (
                                    f"0x0{item['value'][2:5]} 0x0{item['value'][7:10]}"
                                )
                            versioninfo.append(item)
                elif hasattr(entry, "Var"):
                    for var_entry in entry.Var:
                        if not hasattr(var_entry, "entry"):
                            continue
                        item = {}
                        item["name"] = list(var_entry.entry.keys())[0].decode()
                        value = list(var_entry.entry.values())[0]
                        item["value"] = (
                            value.decode() if isinstance(value, bytes) else value
                        )
                        if item["name"] == b"Translation" and len(item["value"]) == 10:
                            item["value"] = (
                                f"0x0{item['value'][2:5]} 0x0{item['value'][7:10]}"
                            )
                        versioninfo.append(item)
            except Exception:
                continue

    return versioninfo


def pe_info(content, exts):
    """返回 PE 字段字典；解析失败或字段计算抛错时，异常向上抛（与原实现一致）。"""
    pe = pefile.PE(data=content)
    try:
        return {
            "pe_size": _pe_size(pe),
            "compile_time": _compile_time(pe),
            "pdb_path": _pdb_path(pe),
            "dll_name": _dll_name(pe, exts),
            "sections": _sections(pe),
            "imports": _imports(pe),
            "versioninfo": _versioninfo(pe),
        }
    finally:
        pe.close()

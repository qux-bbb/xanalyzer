"""文件类型与扩展名判定，纯函数：输入文件内容，输出 (file_type, exts)。

逻辑逐行对应 FileAnalyzer.guess_type_and_ext：先用 libmagic 取描述，再按 ZIP 内部
文件和 OLE 特征细化。判定为 ZIP 但内容损坏时，原实现会打一条 error 日志后按普通
zip 处理；纯函数不做日志，由调用方决定是否记录。
"""
import io
from zipfile import ZipFile

import magic


def guess_type_and_ext(the_content):
    """猜测文件类型和扩展名

    :return: file_type, possible_extension_names
    """
    # magic.from_file不能通过中文路径读取文件，暂时使用magic.from_buffer
    the_file_type = magic.from_buffer(the_content)
    the_ext = []
    if the_file_type.startswith("Zip archive data"):
        the_file = io.BytesIO(the_content)
        # try catch for 3ba5350ecef80a058f5e72ee2ee80c69d7718b9d344ff4a661e1ccfbb1d119f9_broken_zip
        try:
            the_zip = ZipFile(the_file)
            zip_namelist = the_zip.namelist()
            the_zip.close()
        except Exception:
            zip_namelist = []
        if "AndroidManifest.xml" in zip_namelist:
            the_file_type = f"{the_file_type}, APK(Android application package)"
        elif "[Content_Types].xml" in zip_namelist:
            if "word/document.xml" in zip_namelist:
                the_file_type = "Microsoft Word 2007+"
            elif "xl/workbook.xml" in zip_namelist:
                the_file_type = "Microsoft Excel 2007+"
            elif "ppt/presentation.xml" in zip_namelist:
                the_file_type = "Microsoft PowerPoint 2007+"

    if the_file_type.startswith("Composite Document File V2 Document"):
        if "MSI Installer" in the_file_type:
            the_ext = [".msi"]
        elif "WordDocument".encode("utf_16_le") in the_content:
            if "Name of Creating Application: WPS" in the_file_type:
                the_ext = [".doc", ".wps"]
            else:
                the_ext = [".doc"]
        elif "Workbook".encode("utf_16_le") in the_content:
            if "Name of Creating Application: WPS" in the_file_type:
                the_ext = [".xls", ".et"]
            else:
                the_ext = [".xls"]
        elif "PowerPoint Document".encode("utf_16_le") in the_content:
            if "Name of Creating Application: WPS" in the_file_type:
                the_ext = [".ppt", ".dps"]
            else:
                the_ext = [".ppt"]

    if the_file_type.startswith(("PE32+ executable (DLL)", "PE32 executable (DLL)")):
        the_ext = [".dll"]
    elif the_file_type.startswith(
        ("PE32+ executable (native)", "PE32 executable (native)")
    ):
        the_ext = [".sys"]
    elif the_file_type.startswith(
        ("PE32+ executable", "PE32 executable", "MS-DOS executable")
    ):
        the_ext = [".exe"]
    elif the_file_type.startswith("PDF document"):
        the_ext = [".pdf"]
    elif the_file_type == "Microsoft Word 2007+":
        the_ext = [".docx"]
    elif the_file_type == "Microsoft Excel 2007+":
        the_ext = [".xlsx"]
    elif the_file_type == "Microsoft PowerPoint 2007+":
        the_ext = [".pptx"]
    elif the_file_type.startswith("Zip archive data"):
        if "APK(Android application package)" in the_file_type:
            the_ext = [".apk"]
        else:
            the_ext = [".zip"]
    elif the_file_type.startswith("7-zip archive data"):
        the_ext = [".7z"]
    elif the_file_type.startswith("RAR archive data"):
        the_ext = [".rar"]
    elif the_file_type.startswith("gzip compressed data"):
        the_ext = [".gz", ".tar.gz"]
    elif the_file_type.startswith("PNG image data"):
        the_ext = [".png"]
    elif the_file_type.startswith("JPEG image data"):
        the_ext = [".jpg"]
    elif the_file_type.startswith("PC bitmap"):
        the_ext = [".bmp"]
    elif the_file_type.startswith("GIF image data"):
        the_ext = [".gif"]
    elif the_file_type.startswith("Audio file with ID3"):
        the_ext = [".mp3"]
    elif the_file_type.startswith("ISO Media, MP4 Base Media"):
        the_ext = [".mp4"]
    elif the_file_type.startswith("Macromedia Flash Video"):
        the_ext = [".flv"]
    elif the_file_type.startswith("RIFF (little-endian) data, AVI"):
        the_ext = [".avi"]
    elif the_file_type.startswith(("ASCII text", "UTF-8 Unicode text")):
        the_ext = [".txt"]
    elif the_file_type.startswith("tcpdump capture file"):
        the_ext = [".pcap"]
    elif the_file_type.startswith("pcap-ng capture file"):
        the_ext = [".pcapng"]
    elif the_file_type.startswith(("Bourne-Again shell script", "POSIX shell script")):
        the_ext = [".sh"]

    return the_file_type, the_ext


def guess_ext(content):
    """只返回扩展名列表，便于单独移植和比较"""
    return guess_type_and_ext(content)[1]

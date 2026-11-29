import json
import os
from hashlib import md5, sha256
from pathlib import Path

import yara

from xanalyzer import file_type
from xanalyzer.config import Config
from xanalyzer.file_process.elf import ElfAnalyzer
from xanalyzer.file_process.pe import PeAnalyzer
from xanalyzer.file_process.jpg import JpgAnalyzer
from xanalyzer.strscan import (
    find_special_strs,
    find_special_wide_strs,
    find_strs,
    find_wide_strs,
    windows_style_file_size,
)
from xanalyzer.utils import log


class FileAnalyzer:
    packer_yara_rules = None

    def __init__(self, file_path, minstrlen=4):
        self.file_path = file_path
        self.minstrlen = minstrlen
        self.file_size = os.path.getsize(self.file_path)
        the_file = open(self.file_path, "rb")
        the_content = the_file.read()
        the_file.close()
        self.file_type, self.possible_extension_names = self.guess_type_and_ext(
            the_content
        )

        self.packer_list = []
        self.pe_resource_type_list = []
        self.pe_versioninfo = []

        self.init_packer_yara_rules()

    @classmethod
    def init_packer_yara_rules(cls):
        if cls.packer_yara_rules:
            return
        yara_filenames = os.listdir(Config.packer_yara_rules_path)
        yara_dict = {}
        for yara_filename in yara_filenames:
            yara_path = os.path.join(Config.packer_yara_rules_path, yara_filename)
            yara_dict[yara_filename] = yara_path
        cls.packer_yara_rules = yara.compile(filepaths=yara_dict)

    def packer_yara_match(self):
        the_file = open(self.file_path, "rb")
        the_content = the_file.read()
        the_file.close()
        return self.packer_yara_rules.match(data=the_content)

    def guess_type_and_ext(self, the_content):
        """
        猜测文件类型和扩展名
        :return: file_type, possible_extension_names
        """
        return file_type.guess_type_and_ext(the_content)

    @staticmethod
    def get_windows_style_file_size(tmp_size):
        """得到windows风格的文件大小展示"""
        return windows_style_file_size(tmp_size)

    def get_md5_sha256(self):
        the_file = open(self.file_path, "rb")
        file_content = the_file.read()
        the_file.close()
        md5_value = md5(file_content).hexdigest()
        sha256_value = sha256(file_content).hexdigest()
        return (md5_value, sha256_value)

    def get_strs(self):
        the_file = open(self.file_path, "rb")
        file_content = the_file.read()
        the_file.close()
        return find_strs(file_content, self.minstrlen)

    def get_wide_strs(self):
        the_file = open(self.file_path, "rb")
        file_content = the_file.read()
        the_file.close()
        return find_wide_strs(file_content, self.minstrlen)

    def get_special_strs(self):
        the_file = open(self.file_path, "rb")
        file_content = the_file.read()
        the_file.close()
        return find_special_strs(file_content)

    def get_special_wide_strs(self):
        the_file = open(self.file_path, "rb")
        file_content = the_file.read()
        the_file.close()
        return find_special_wide_strs(file_content)

    def get_tool_recommendations(self):
        recommended_tool_names = []

        if self.file_type.startswith(("PE", "MS-DOS executable")):
            recommended_tool_names.append("XPEViewer")

            for item in self.pe_versioninfo:
                if (
                    item["name"] == "Comments"
                    and item["value"] == "This installation was built with Inno Setup."
                ):
                    recommended_tool_names.append("Innounp")
                    break

            if "Mono/.Net assembly" in self.file_type:
                recommended_tool_names.append("dnSpy")

            if "Nullsoft Installer" in self.file_type:
                recommended_tool_names.append("7z-build-nsis")

            for extension in [
                ".ico",
                ".png",
                ".jpg",
                ".bmp",
                ".gif",
                ".exe",
                ".dll",
                ".sys",
            ]:
                if extension in self.pe_resource_type_list:
                    recommended_tool_names.append("Resource Hacker")
                    break
        elif self.file_type.startswith("ELF"):
            recommended_tool_names.append("XELFViewer")
        elif "APK(Android application package)" in self.file_type:
            recommended_tool_names.append("JADX")
        elif "Name of Creating Application: WPS" in self.file_type:
            recommended_tool_names.append("WPS Office")
        elif (
            "Microsoft Word 2007+" == self.file_type
            or "Name of Creating Application: Microsoft Office Word" in self.file_type
        ):
            recommended_tool_names.append("Microsoft Office Word")
        elif (
            "Microsoft Excel 2007+" == self.file_type
            or "Name of Creating Application: Microsoft Office Excel" in self.file_type
        ):
            recommended_tool_names.append("Microsoft Office Excel")
        elif (
            "Microsoft PowerPoint 2007+" == self.file_type
            or "Name of Creating Application: Microsoft Office PowerPoint"
            in self.file_type
        ):
            recommended_tool_names.append("Microsoft Office PowerPoint")
        elif self.file_type.startswith(
            ("tcpdump capture file", "pcap-ng capture file")
        ):
            recommended_tool_names.extend(["Wireshark", "BruteShark"])

        for packer in self.packer_list:
            if packer.startswith("UPX "):
                recommended_tool_names.append("UPX")
            if packer.startswith("PyInstaller,"):
                recommended_tool_names.append("PyInstaller Extractor")

        if ".xls" in self.possible_extension_names:
            recommended_tool_names.append("oletools")
        elif ".msi" in self.possible_extension_names:
            recommended_tool_names.append("lessmsi")

        with open(Config.tools_info_path, "r") as f:
            tools_info = json.load(f)
        recommended_tool_info_list = []
        for recommended_tool_name in recommended_tool_names:
            recommended_tool_info_list.append(
                f"{recommended_tool_name}: {tools_info.get(recommended_tool_name)}"
            )
        return recommended_tool_info_list

    def str_scan(self):
        all_strs = self.get_strs()
        if all_strs:
            log.info(f"str num: {len(all_strs)}")
            if Config.conf["save_flag"]:
                str_file_name = Path(self.file_path).name + "_strings.txt"
                str_data_path = os.path.join(
                    Config.conf["analyze_data_path"], str_file_name
                )
                with open(str_data_path, "wb") as f:
                    for a_str in all_strs:
                        f.write(a_str + b"\n")
                log.info(f"{str_file_name} saved")

        all_wide_strs = self.get_wide_strs()
        if all_wide_strs:
            log.info(f"wide str num: {len(all_wide_strs)}")
            if Config.conf["save_flag"]:
                wide_str_file_name = Path(self.file_path).name + "_wide_strings.txt"
                wide_str_data_path = os.path.join(
                    Config.conf["analyze_data_path"], wide_str_file_name
                )
                with open(wide_str_data_path, "wb") as f:
                    for a_str in all_wide_strs:
                        f.write(a_str + b"\n\x00")
                log.info(f"{wide_str_file_name} saved")

                wide_to_normal_str_file_name = (
                    Path(self.file_path).name + "_wide_to_normal_strings.txt"
                )
                wide_to_normal_str_data_path = os.path.join(
                    Config.conf["analyze_data_path"], wide_to_normal_str_file_name
                )
                with open(wide_to_normal_str_data_path, "wb") as f:
                    for a_str in all_wide_strs:
                        normal_str = a_str.replace(b"\x00", b"")
                        f.write(normal_str + b"\n")
                log.info(f"{wide_to_normal_str_file_name} saved")

        special_strs = self.get_special_strs()
        if special_strs:
            log.info(f"special strs num: {len(special_strs)}")
            if Config.conf["save_flag"]:
                special_str_file_name = (
                    Path(self.file_path).name + "_special_strings.txt"
                )
                str_data_path = os.path.join(
                    Config.conf["analyze_data_path"], special_str_file_name
                )
                with open(str_data_path, "wb") as f:
                    for a_str in special_strs:
                        f.write(a_str + b"\n")
                log.info(f"{special_str_file_name} saved")

        special_wide_strs = self.get_special_wide_strs()
        if special_wide_strs:
            log.info(f"special wide str num: {len(special_wide_strs)}")
            if Config.conf["save_flag"]:
                special_wide_str_file_name = (
                    Path(self.file_path).name + "_special_wide_strings.txt"
                )
                special_wide_str_data_path = os.path.join(
                    Config.conf["analyze_data_path"], special_wide_str_file_name
                )
                with open(special_wide_str_data_path, "wb") as f:
                    for a_str in special_wide_strs:
                        f.write(a_str + b"\n\x00")
                log.info(f"{special_wide_str_file_name} saved")

    def tool_recommendations_scan(self):
        recommended_tool_info_list = self.get_tool_recommendations()
        if recommended_tool_info_list:
            log.info("recommended tool info:")
            for recommended_tool_info in recommended_tool_info_list:
                log.info(f"    {recommended_tool_info}")

    def run(self):
        md5_value, sha256_value = self.get_md5_sha256()
        log.info("md5: {}".format(md5_value))
        log.info("sha256: {}".format(sha256_value))
        log.info("file type: {}".format(self.file_type))
        log.info("possible extension names: {}".format(self.possible_extension_names))
        log.info("file size: {}({})".format(self.file_size, hex(self.file_size)))
        log.info(
            "windows style file size: {}".format(
                self.get_windows_style_file_size(self.file_size)
            )
        )

        self.str_scan()

        if self.file_type.startswith(("PE", "MS-DOS executable")):
            # 把自身传入，让PeAnalyzer可以使用和修改FileAnalyzer实例(属性和方法)
            pe_analyzer = PeAnalyzer(self)
            pe_analyzer.run()
        elif self.file_type.startswith("ELF"):
            elf_analyzer = ElfAnalyzer(self)
            elf_analyzer.run()
        elif self.file_type.startswith("JPEG image data"):
            jpg_analyzer = JpgAnalyzer(self)
            jpg_analyzer.run()

        self.tool_recommendations_scan()

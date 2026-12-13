from setuptools import setup, find_packages


def requirements():
    with open("requirements.txt", "r", encoding="utf-8") as fh:
        lines = (line.strip() for line in fh)
        return [line for line in lines if line and not line.startswith("#")]


setup(
    name="xanalyzer",
    version=open("xanalyzer/VERSION", "r").read(),
    packages=find_packages(),
    package_data={
        "xanalyzer": [
            "data/UserDB.TXT",
            "data/yara_rules/packers/*",
            "data/tools_info.json",
            "VERSION",
        ],
    },
    author="qux-bbb",
    description="Analyzer for files and urls",
    long_description=open("README.md", "r", encoding="utf8").read(),
    long_description_content_type="text/markdown",
    entry_points={
        "console_scripts": [
            "xanalyzer = xanalyzer.main:main",
            "xa = xanalyzer.main:main",
        ],
    },
    install_requires=requirements(),
)

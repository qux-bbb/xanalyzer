from pathlib import Path

from xanalyzer.cert_info import cert_fields

cur_dir_path = Path(__file__).parent


def test_signing_time_comes_from_rfc3161_countersignature():
    fields = cert_fields((cur_dir_path / "test_data" / "java.exe_").read_bytes())
    assert fields[0]["signing_time"] == "2020-09-16 20:06:58+00:00"


def test_signing_time_is_null_without_timestamp():
    for name in ("Hello32.sys_", "Hello64.sys_"):
        fields = cert_fields((cur_dir_path / "test_data" / name).read_bytes())
        assert fields[0]["signing_time"] is None

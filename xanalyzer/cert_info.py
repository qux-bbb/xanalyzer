"""Authenticode 证书字段，纯函数：输入 PE 内容，输出证书的解析字段。

对应 PeAnalyzer.verify_cert 中与验签结论无关的部分（subject / issuer / serial /
有效期 / 签名时间）。验签结论由调用方单独计算：signify 的 verify() 会把链信任和
时间戳混在一起，在本项目的样本上恒为 invalid，不适合作为移植基准。
"""
import io

import pefile
from signify.authenticode.signed_file import SignedPEFile

_SECURITY_INDEX = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]


def _has_signature(content):
    pe = pefile.PE(data=content)
    try:
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(directory) <= _SECURITY_INDEX:
            return False
        entry = directory[_SECURITY_INDEX]
        return bool(entry.Size and entry.VirtualAddress)
    finally:
        pe.close()


def cert_fields(content):
    """返回证书字段列表；没有签名表时返回 None（与原实现一致）"""
    if not _has_signature(content):
        return None

    fields = []
    try:
        signed = SignedPEFile(io.BytesIO(content))
        for signed_data in signed.embedded_signatures:
            signer_info = signed_data.signer_info
            serial_number = signer_info.serial_number
            issuer_dn = signer_info.issuer.dn
            cert = None
            for candidate in signed_data.certificates:
                if (
                    candidate.serial_number == serial_number
                    and candidate.issuer.dn == issuer_dn
                ):
                    cert = candidate
                    break
            if not cert:
                continue

            countersigner = signer_info.countersigner
            signing_time = countersigner.signing_time if countersigner else None
            if signing_time is not None:
                signing_time = signing_time.replace(microsecond=0)
            fields.append(
                {
                    "subject": cert.subject.dn,
                    "issuer": cert.issuer.dn,
                    "serial_number": str(cert.serial_number),  # 原实现存 int，这里统一成打印用的十进制字符串
                    "signing_time": str(signing_time) if signing_time else None,
                    "valid_from": str(cert.valid_from),
                    "valid_to": str(cert.valid_to),
                }
            )
    except Exception:
        # 与原实现一致：解析失败时返回已收集到的部分
        pass

    return fields

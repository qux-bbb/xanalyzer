"""JPG 尾部检查，纯函数：输入文件内容，输出原实现的 weird_jpg_info 字典。"""


def jpg_tail_info(content):
    """获取jpg可疑文件尾信息"""
    weird_jpg_info = {"is_weird": False, "has_ffd9": True}

    if content.endswith(b"\xff\xd9"):
        return weird_jpg_info

    weird_jpg_info["is_weird"] = True
    last_ffd9_pos = content.rfind(b"\xff\xd9")
    if last_ffd9_pos == -1:
        weird_jpg_info["has_ffd9"] = False
    else:
        possible_jpg_size = last_ffd9_pos + 2
        possible_extra_size = len(content) - possible_jpg_size
        tail = content[last_ffd9_pos + 2 :]
        if len(tail) < 6:
            extra = tail
        else:
            extra = tail[:6] + b"..."
        weird_jpg_info["possible_jpg_size"] = possible_jpg_size
        weird_jpg_info["possible_extra_size"] = possible_extra_size
        weird_jpg_info["extra"] = extra

    return weird_jpg_info

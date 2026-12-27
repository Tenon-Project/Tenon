"""节点搜索工具：解析搜索串中的 tag:/group:/status: 过滤语法。"""

import re


def extract_search_info(search_string):
    """从搜索串中提取过滤条件与普通搜索词。

    Args:
        search_string: 原始搜索串，可包含 tag:/group:/status: 过滤。

    Returns:
        （普通搜索词、标签列表、组列表、状态值）元组；无状态过滤时状态为 None。
    """
    tag_pattern = r'tag:(\w+)'
    group_pattern = r'group:(\w+)'
    status_pattern = r'status:(online|offline|uninitialized|warning)'

    tags = re.findall(tag_pattern, search_string)
    groups = re.findall(group_pattern, search_string)
    status = re.findall(status_pattern, search_string)

    # 提取正常的搜索信息（假定位于字符串开头）
    start_index = len(search_string)
    for tag in tags:
        tag_index = search_string.find(f'tag:{tag}')
        if tag_index != -1 and tag_index < start_index:
            start_index = tag_index
    for group in groups:
        group_index = search_string.find(f'group:{group}')
        if group_index != -1 and group_index < start_index:
            start_index = group_index
    for node_status in status:
        status_index = search_string.find(f'status:{node_status}')
        if status_index != -1 and status_index < start_index:
            start_index = status_index

    normal_search_info = search_string[:start_index].strip()

    return normal_search_info, tags, groups, status[0] if len(status) > 0 else None

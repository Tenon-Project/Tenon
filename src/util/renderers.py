"""DRF 渲染器适配：沿用项目既有的 JSON 编码实现。"""

from rest_framework.renderers import JSONRenderer

from src.util.jsonEncoder import ComplexEncoder


class TenonJSONRenderer(JSONRenderer):
    """使用项目原有 ComplexEncoder 的 DRF JSON Renderer。"""

    encoder_class = ComplexEncoder

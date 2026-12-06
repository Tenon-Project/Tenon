from rest_framework.renderers import JSONRenderer

from src.util.jsonEncoder import ComplexEncoder


class TenonJSONRenderer(JSONRenderer):
    """使用项目原有 ComplexEncoder 的 DRF JSON Renderer。"""

    encoder_class = ComplexEncoder

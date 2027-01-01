"""只读网关桥；每个请求包括条件取件都要再次验证租约。"""
from __future__ import annotations

import base64
import binascii
import hmac
import os
from django.http import HttpRequest
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView
from src.util.response_serializers import api_success
from .services.catalog import resolve
from .services.routing import checked_slug,components
from .services.sessions import authorize


class GatewayEndpoint(APIView):
    """部署内网密钥与执行端凭证同时成立才响应。"""

    authentication_classes=()
    permission_classes=()

    def dispatch(self,request: HttpRequest,*args,**kwargs) -> Response:
        secret=os.getenv("TENON_GATEWAY_INTERNAL_SECRET","")
        supplied=request.META.get("HTTP_X_TENON_GATEWAY_SECRET","")
        if not secret or not hmac.compare_digest(secret.encode(),supplied.encode()):
            from django.http import JsonResponse
            return JsonResponse({"code":"forbidden"},status=403)
        return super().dispatch(request,*args,**kwargs)

    def post(self,request: Request, *, decision: str) -> Response:
        data=request.data
        expected={"authorization","repository","format"} | ({"path"} if decision=="resolve" else set())
        partial=decision=="resolve" and isinstance(data,dict) and "offset" in data
        if partial:
            expected|={"offset","generation"}
        if not isinstance(data,dict) or set(data)!=expected or not all(isinstance(v,str) and len(v)<=2048 for v in data.values()):
            return Response({"code":"invalid_request"},status=400)
        try:
            repo=checked_slug(data["repository"])
            if data["format"] not in ("apt","yum","apk"):
                raise ValueError
            if decision=="resolve":
                components(data["path"])
            auth=data["authorization"]
            username=""
            scheme,_,value=auth.partition(" ")
            if scheme.lower()=="basic":
                raw=base64.b64decode(value,validate=True).decode("ascii")
                username,sep,value=raw.partition(":")
                if not sep or not username:
                    raise ValueError
            elif scheme.lower()!="bearer":
                raise ValueError
        except (binascii.Error,UnicodeError,ValueError):
            return Response({"code":"invalid_request"},status=400)
        member=authorize(value,repo,data["format"],username)
        if member is None:
            return Response({"code":"unauthorized"},status=401)
        if decision=="authorize":
            return api_success(data={"state":"authorized"})
        try:
            if partial:
                if not all(v.isascii() and v.isdecimal() and len(v)<=16 for v in (data["offset"],data["generation"])):
                    raise ValueError
                outcome=resolve(member,data["path"],offset=int(data["offset"]),generation=int(data["generation"]))
            else:outcome=resolve(member,data["path"])
        except ValueError:
            return Response({"code":"not_found"},status=404)
        if outcome is None:
            return Response({"code":"not_found"},status=404)
        return api_success(data=outcome)

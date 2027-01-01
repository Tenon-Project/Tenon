import argparse
import asyncio
import hashlib
import os
import socket
from collections import OrderedDict

from aiohttp import WSMsgType, web


def create_app():
    counts = OrderedDict()

    async def handle(request):
        key = request.headers.get("X-Request-ID", "")[:96]
        if request.path == "/count":
            return web.json_response({"count": counts.get(request.query.get("id"), 0)})
        if key:
            counts[key] = counts.get(key, 0) + 1
            if len(counts) > 4096:
                counts.popitem(last=False)
        if request.path == "/download":
            # Dedicated acceptance endpoint, bounded to 64 MiB. Generate
            # fixed-size chunks; the server never assembles the entire body.
            raw = request.query.get("size", "")
            if not raw.isascii() or not raw.isdigit() or len(raw) > 9:
                raise web.HTTPBadRequest()
            remaining = int(raw)
            if remaining > 64 * 1024 * 1024:
                raise web.HTTPRequestEntityTooLarge(max_size=64 * 1024 * 1024, actual_size=remaining)
            response = web.StreamResponse(headers={"Content-Type": "application/octet-stream", "Content-Length": str(remaining)})
            await response.prepare(request)
            chunk = bytes(range(256)) * 256
            while remaining:
                take = min(remaining, len(chunk))
                await response.write(chunk[:take])
                remaining -= take
            await response.write_eof()
            return response
        if request.path == "/ws":
            socket = web.WebSocketResponse()
            await socket.prepare(request)
            async for message in socket:
                if message.type == WSMsgType.TEXT:
                    await socket.send_str(message.data)
                elif message.type == WSMsgType.BINARY:
                    await socket.send_bytes(message.data)
            return socket
        if request.path == "/sse":
            response = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
            await response.prepare(request)
            for index in range(120):
                await response.write(f"data: {index}\n\n".encode())
                await asyncio.sleep(1)
            return response
        digest = hashlib.sha256()
        size = 0
        async for chunk in request.content.iter_chunked(65536):
            size += len(chunk)
            digest.update(chunk)
        return web.json_response({
            "method": request.method, "path": request.path, "size": size,
            "sha256": digest.hexdigest(), "request_id": key,
            "has_authorization": "Authorization" in request.headers,
            "has_cookie": "Cookie" in request.headers,
        })

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", handle)
    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=19080)
    args = parser.parse_args()
    descriptor = os.environ.get("TENON_PREBOUND_FD")
    if descriptor is not None:
        listener = socket.socket(fileno=int(descriptor))
        web.run_app(create_app(), sock=listener, access_log=None, handler_cancellation=True)
    else:
        web.run_app(create_app(), host=args.host, port=args.port, access_log=None, handler_cancellation=True)

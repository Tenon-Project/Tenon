import argparse
import asyncio
import hashlib
import uuid

from aiohttp import ClientSession, ClientTimeout


async def check(base):
    request_id = uuid.uuid4().hex
    data = bytes(range(256)) * 65536
    async with ClientSession(timeout=ClientTimeout(total=15), raise_for_status=True) as client:
        async with client.post(base + "/upload", data=data, headers={"X-Request-ID": request_id}) as response:
            result = await response.json()
            assert result["size"] == len(data)
            assert result["sha256"] == hashlib.sha256(data).hexdigest()
            assert result["request_id"] == request_id
        async with client.get(base + "/download", params={"size": str(len(data))}) as response:
            digest = hashlib.sha256()
            total = 0
            async for chunk in response.content.iter_chunked(65536):
                digest.update(chunk)
                total += len(chunk)
            assert total == len(data)
            assert digest.hexdigest() == hashlib.sha256(data).hexdigest()
        async with client.get(base + "/count", params={"id": request_id}) as response:
            assert await response.json() == {"count": 1}
        async with client.get(base + "/sse") as response:
            assert await response.content.readuntil(b"\n\n") == b"data: 0\n\n"
            assert await response.content.readuntil(b"\n\n") == b"data: 1\n\n"
        async with client.ws_connect(base + "/ws") as socket:
            await socket.send_str(request_id)
            assert await socket.receive_str() == request_id
            await socket.send_bytes(data[:65536])
            assert await socket.receive_bytes() == data[:65536]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("base", nargs="?", default="http://127.0.0.1:19080")
    asyncio.run(check(parser.parse_args().base.rstrip("/")))

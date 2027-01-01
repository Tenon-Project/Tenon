import aiohttp
import asyncio
import base64
import threading
import time
from contextvars import ContextVar
from concurrent.futures import Future
from typing import Optional

from asgiref.sync import async_to_sync

from src.apps.tdengine.config import get_tdengine_config
from src.apps.tdengine.exceptions import TDengineConnectionError, TDengineQueryError
from src.util.logger import Log


HISTORY_QUERY_CONCURRENCY = 4
HISTORY_QUERY_TOTAL_SECONDS = 8
HISTORY_QUERY_CONNECT_SECONDS = 2
HISTORY_QUERY_READ_SECONDS = 5
HISTORY_PROBE_SECONDS = 2
HISTORY_COOLDOWN_SECONDS = 5

_REQUEST_PROFILE: ContextVar[str] = ContextVar("tdengine_request_profile", default="")


class TDengineHistoryBusyError(TDengineQueryError):
    """Historical query admission is full; this does not mean TDengine is down."""


class TDengineHistoryTimeoutError(TDengineQueryError):
    """A historical SQL query exceeded its budget while the service remained reachable."""


class TDengineClient:
    """TDengine REST API 异步与同步客户端封装。"""

    def __init__(self):
        """初始化客户端配置、会话与跨循环协调状态。"""
        self._config = get_tdengine_config()
        self._async_session: Optional[aiohttp.ClientSession] = None
        self._async_session_loop: Optional[asyncio.AbstractEventLoop] = None
        self._lock = threading.Lock()
        # aiohttp 会话的创建与关闭必须串行，锁本身也绑定到创建它的循环
        self._async_lock: Optional[asyncio.Lock] = None
        self._async_lock_loop: Optional[asyncio.AbstractEventLoop] = None
        self._initialized = False
        # 初始化协调：首个调用者建 Event 并执行初始化，并发后到者 await 它。
        # 同时兼作重入保护（ensure_stables 内部会走 aexecute → ensure_initialized）。
        self._init_event: Future[None] | None = None
        # 初始化归属的 asyncio task：用于识别"初始化流程内部的重入"，
        # 避免初始化者 await 自己的完成信号而死锁。
        self._init_task: Optional[asyncio.Task] = None
        self._active_requests = 0
        self._history_slots = threading.BoundedSemaphore(HISTORY_QUERY_CONCURRENCY)
        self._history_probe_lock = threading.Lock()
        self._history_cooldown_until = 0.0

    def _get_async_lock(self) -> asyncio.Lock:
        """惰性创建 asyncio.Lock，避免在模块加载时绑定事件循环。

        Returns:
            绑定到当前运行事件循环的异步锁。
        """
        loop = asyncio.get_running_loop()
        if self._async_lock is None or self._async_lock_loop is not loop:
            self._async_lock = asyncio.Lock()
            self._async_lock_loop = loop
        return self._async_lock

    async def areconfigure(self):
        """异步重新加载 TDengine 配置并关闭旧会话。"""
        async with self._get_async_lock():
            session = self._async_session
            self._async_session = None
            self._async_session_loop = None
            self._initialized = False
            self._init_event = None
            self._init_task = None
            self._config = get_tdengine_config()
            self._history_cooldown_until = 0.0
            self._async_lock = None
            self._async_lock_loop = None
        if session and not session.closed:
            await session.close()

    def reconfigure(self):
        """同步重新加载 TDengine 配置并安排关闭旧会话。"""
        session = self._async_session
        self._async_session = None
        self._async_session_loop = None
        self._config = get_tdengine_config()
        self._history_cooldown_until = 0.0
        self._initialized = False
        self._init_event = None
        self._init_task = None
        self._async_lock = None
        self._async_lock_loop = None
        if session and not session.closed:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                async_to_sync(session.close)()
            else:
                loop.create_task(session.close())

    @property
    def url(self) -> str:
        """返回去除末尾斜杠的 TDengine REST 服务地址。

        Returns:
            规范化后的服务 URL 字符串。
        """
        return self._config['url'].rstrip('/')

    @property
    def database(self) -> str:
        """返回当前配置的 TDengine 数据库名称。

        Returns:
            数据库名称字符串。
        """
        return self._config['database']

    def _auth_header(self) -> dict:
        """构造 Basic 认证请求头。

        Returns:
            包含 ``Authorization`` 键的请求头字典。
        """
        token = base64.b64encode(
            f"{self._config['user']}:{self._config['password']}".encode()
        ).decode()
        return {'Authorization': f'Basic {token}'}

    def _headers(self) -> dict:
        """构造 REST SQL 请求所需的完整 HTTP 头。

        Returns:
            包含认证头与 ``Content-Type`` 的字典。
        """
        return {
            **self._auth_header(),
            'Content-Type': 'application/json',
        }

    def _rest_url(self) -> str:
        """返回不带数据库后缀的 REST SQL 端点 URL。

        Returns:
            ``/rest/sql`` 完整 URL。
        """
        return f"{self.url}/rest/sql"

    def _rest_url_with_db(self) -> str:
        """返回绑定当前数据库的 REST SQL 端点 URL。

        Returns:
            ``/rest/sql/<database>`` 完整 URL。
        """
        return f"{self.url}/rest/sql/{self._config['database']}"

    # TDengine REST 把"后端 taosd 不可达"也返回 HTTP 200，靠响应体 code 区分。
    # code=11 = Unable to establish connection（taosd 挂掉而 taosadapter 存活
    # 时的典型形态），这类必须按连接失败处理，否则会被当成 SQL 错误吞掉。
    _CONNECTION_ERROR_CODES = frozenset({11})
    # 只保留真正表示「连不上服务端」的措辞。不要加裸 "timeout"：TDengine
    # 的 code=600/608 是**查询执行超时**（SQL 跑太久），服务本身是健康的，
    # 归类成连接失败会让全系统写入误降级。
    _CONNECTION_ERROR_HINTS = (
        'unable to establish connection',
        'connection refused',
        'connection reset',
        'connection timed out',
        'network is unreachable',
    )

    @classmethod
    def _is_connection_error_body(cls, body: dict) -> bool:
        """判断 REST 响应体是否表示「TDengine 不可达」。

        Args:
            body: 已解析的 REST 响应 JSON。

        Returns:
            bool: 连接类失败（应降级）为 True；SQL/数据错误为 False。
        """
        try:
            code = int(body.get('code') or 0)
        except (TypeError, ValueError):
            code = 0
        if code in cls._CONNECTION_ERROR_CODES:
            return True
        desc = str(body.get('desc') or '').lower()
        return any(hint in desc for hint in cls._CONNECTION_ERROR_HINTS)

    @classmethod
    def _check_response_body(cls, body: dict, sql: str) -> None:
        """检查 TDengine REST 响应体，错误时抛出对应异常。

        连接类错误（code=11 等）抛 ``TDengineConnectionError``，让上层降级；
        其余非零 code 是真正的 SQL/数据错误，抛 ``TDengineQueryError``。

        Args:
            body: 已解析的 REST 响应 JSON。
            sql: 原始 SQL（用于错误信息）。

        Raises:
            TDengineConnectionError: 后端不可达。
            TDengineQueryError: SQL 或数据错误。
        """
        if body.get('code', 0) != 0:
            err = body.get('desc', 'unknown error')
            if cls._is_connection_error_body(body):
                raise TDengineConnectionError(f"TDengine 连接不可用: {err}")
            raise TDengineQueryError(f"TDengine SQL error: {err}, SQL: {sql}")

    @staticmethod
    def _parse_rows(body: dict) -> list[dict]:
        """将 TDengine 响应体解析为字典列表。

        Args:
            body: 已解析的 REST 响应 JSON。

        Returns:
            按列名映射的行字典列表；响应码非零时返回空列表。
        """
        if body.get('code', -1) != 0:
            return []
        columns = [col[0] for col in body.get('column_meta', [])]
        rows = body.get('data', [])
        return [dict(zip(columns, row)) for row in rows]

    @staticmethod
    def _is_insert_success(body: dict) -> bool:
        """判断 INSERT 是否成功。

        Args:
            body: 已解析的 REST 响应 JSON。

        Returns:
            响应码为 0 时返回 True，否则返回 False。
        """
        return body.get('code', -1) == 0

    async def _raw_aexecute(self, sql: str, db: Optional[str] = None) -> dict:
        """执行底层异步 SQL 请求，不做初始化检查以避免递归。

        Args:
            sql: 待执行的 SQL 语句。
            db: 可选目标数据库名称；为空时请求根 SQL 端点。

        Returns:
            已解析的 TDengine REST 响应 JSON。

        Raises:
            TDengineConnectionError: 后端不可达。
            TDengineQueryError: SQL 或数据错误。
        """
        url = f"{self.url}/rest/sql/{db}" if db else f"{self.url}/rest/sql"
        Log.debug(f"TDengine Request SQL: {sql[:200]}")
        # 会话创建走同一把锁，避免并发请求各自建出多个 aiohttp 会话
        current_loop = asyncio.get_running_loop()
        stale_session: Optional[aiohttp.ClientSession] = None
        stale_loop: Optional[asyncio.AbstractEventLoop] = None
        with self._lock:
            temporary = self._active_requests > 0 and self._async_session_loop is not current_loop
            if temporary:
                session = aiohttp.ClientSession()
            elif (
                self._async_session is None
                or self._async_session.closed
                or self._async_session_loop is not current_loop
            ):
                stale_session = self._async_session
                stale_loop = self._async_session_loop
                self._async_session = aiohttp.ClientSession()
                self._async_session_loop = current_loop
                session = self._async_session
            else:
                session = self._async_session
            if not temporary:
                self._active_requests += 1
        if stale_session is not None and not stale_session.closed:
            # aiohttp 会话与其创建时的循环绑定：在别的循环上 await close()
            # 会触发 "Future attached to a different loop"。旧循环仍在运行时
            # 把关闭调度回旧循环；旧循环已结束（asyncio.run 收尾）时传输层
            # 已随之销毁，直接丢弃引用即可。
            try:
                if stale_loop is current_loop:
                    await stale_session.close()
                elif stale_loop is not None and not stale_loop.is_closed():
                    asyncio.run_coroutine_threadsafe(
                        stale_session.close(), stale_loop,
                    )
            except Exception as exc:
                Log.warning(f"TDengine 旧会话清理失败（忽略）: {exc}")
        profile = _REQUEST_PROFILE.get()
        if profile == "history":
            timeout = aiohttp.ClientTimeout(
                total=HISTORY_QUERY_TOTAL_SECONDS,
                connect=HISTORY_QUERY_CONNECT_SECONDS,
                sock_connect=HISTORY_QUERY_CONNECT_SECONDS,
                sock_read=HISTORY_QUERY_READ_SECONDS,
            )
        elif profile == "probe":
            timeout = aiohttp.ClientTimeout(
                total=HISTORY_PROBE_SECONDS, connect=1, sock_connect=1, sock_read=1,
            )
        else:
            timeout = aiohttp.ClientTimeout(total=30)
        try:
            async with session.post(
                url,
                data=sql.encode('utf-8'),
                headers=self._headers(),
                timeout=timeout,
            ) as resp:
                body = await resp.json()
                self._check_response_body(body, sql)
                return body
        finally:
            if temporary:
                await session.close()
            else:
                with self._lock:
                    self._active_requests -= 1

    async def ensure_database(self):
        """确保目标数据库已创建并切换到该数据库。"""
        db = self._config['database']
        keep = self._config['keep_days']
        await self._raw_aexecute(f"CREATE DATABASE IF NOT EXISTS {db} KEEP {keep}d BUFFER 96")
        await self._raw_aexecute(f"USE {db}")

    async def ensure_initialized(self) -> None:
        """初始化数据库和超级表，并让不同事件循环共享初始化结果。"""
        task = asyncio.current_task()
        with self._lock:
            if self._initialized or (task is not None and self._init_task is task):
                return
            event = self._init_event
            is_owner = event is None
            if is_owner:
                event = Future()
                self._init_event = event
                self._init_task = task

        if not is_owner:
            await asyncio.shield(asyncio.wrap_future(event))
            return

        try:
            await self.ensure_database()
            from src.apps.tdengine.schema import ensure_stables

            await ensure_stables(client=self)
            with self._lock:
                if self._init_event is event:
                    self._initialized = True
            event.set_result(None)
        except BaseException as exc:
            if isinstance(exc, asyncio.CancelledError):
                if _REQUEST_PROFILE.get() == "history":
                    event.set_exception(TDengineHistoryTimeoutError("TDengine 历史查询初始化已中断"))
                else:
                    event.set_exception(TDengineConnectionError('TDengine 初始化已中断'))
            else:
                event.set_exception(exc)
            raise
        finally:
            with self._lock:
                if self._init_event is event:
                    self._init_event = None
                    self._init_task = None

    async def aexecute(self, sql: str) -> dict:
        """确保初始化完成后执行异步 SQL 语句。

        Args:
            sql: 待执行的 SQL 语句。

        Returns:
            已解析的 TDengine REST 响应 JSON。

        Raises:
            TDengineConnectionError: 未配置地址、连接失败或请求超时。
            TDengineQueryError: SQL 执行错误或未分类执行异常。
        """
        if not str(self._config.get('url') or '').strip():
            # 未配置 TDengine：给出可读的业务语义，而不是 aiohttp 的
            # InvalidUrlClientError('/rest/sql')（url 为空时的原始形态）。
            raise TDengineConnectionError("TDengine 未配置（TDENGINE_URL 为空），无法执行查询")
        try:
            # ensure_initialized 也会做建库/建超表等远端调用，不可达时同样
            # 抛连接异常；它必须与 _raw_aexecute 在同一个 try 里，否则
            # 裸 aiohttp.ClientError 会穿透（ainsert 只吞 TDengineQueryError
            # 之外的都上抛，但调用方拿到的是未归类的 aiohttp 异常）。
            await self.ensure_initialized()
            return await self._raw_aexecute(sql, db=self._config['database'])
        except TDengineConnectionError:
            # 底层已归类为连接失败：必须原样上抛，不得被下面兜底包成
            # TDengineQueryError（那会被 ainsert 吞成 False → 静默丢数据）。
            raise
        except asyncio.TimeoutError as e:
            # aiohttp 的 ClientTimeout 抛 asyncio.TimeoutError，其 MRO 是
            # TimeoutError → OSError → Exception，既不是 aiohttp.ClientError
            # 也不是 TDengineQueryError。必须显式归类为连接类失败：否则它
            # 会落到下面的 except Exception 被包装成 TDengineQueryError，
            # 再被 ainsert 吞成 False——写路径会静默丢数据且不触发降级。
            raise TDengineConnectionError(f"TDengine 请求超时: {e}")
        except aiohttp.ClientError as e:
            raise TDengineConnectionError(f"TDengine connection error: {e}")
        except TDengineQueryError as e:
            self._forget_initialization_if_schema_lost(e)
            raise
        except Exception as e:
            raise TDengineQueryError(f"TDengine execute error: {e}")

    # schema 被清空/重建后必须重新初始化的错误特征：TDengine 容器重建、
    # 卷被清空、库被 DROP 之后，``_initialized`` 若仍为 True 就永远不会
    # 重建库与超表，所有写入持续失败且不会自愈。
    #
    # 刻意 **不** 包含 "table does not exist" 与 "db is not specified" 之外的
    # 子表级措辞：查一个从未上报过数据的新节点会正常返回 "table does not
    # exist"，若把它当 schema 丢失，每次读新节点都会重跑 7 条超级表 DDL。
    _SCHEMA_LOST_HINTS = (
        'db is not specified',
        'database not specified',
        'database does not exist',
        'database in creating status',
        'conflict transaction not completed',
    )

    def _forget_initialization_if_schema_lost(self, exc: BaseException) -> None:
        """检测到 schema 丢失类错误时复位初始化标志，使下一次调用重建。

        除了复位 ``_initialized``，还必须清空进程级子表缓存
        ``_SUBTABLE_CREATED``：那个缓存按 (超表, 子表名) 记住"建过了"，
        库被重建后子表其实已不存在，不清它则 DDL 永远不会重发。

        Args:
            exc: 捕获到的查询异常。
        """
        message = str(exc).lower()
        if not any(hint in message for hint in self._SCHEMA_LOST_HINTS):
            return
        self._initialized = False
        try:
            from src.apps.tdengine.schema import invalidate_subtable_cache

            invalidate_subtable_cache()
        except Exception as cache_exc:
            Log.debug(f"清理子表缓存失败（忽略）: {cache_exc}")
        Log.warning(
            f"TDengine schema 状态异常，已复位初始化标志与子表缓存以便重建: {exc}",
        )

    async def aquery(self, sql: str) -> list[dict]:
        """异步执行查询语句并将结果解析为字典列表。

        Args:
            sql: 待执行的查询 SQL。

        Returns:
            查询结果行字典列表。
        """
        profile = _REQUEST_PROFILE.get()
        if profile == "probe":
            return self._parse_rows(await self._raw_aexecute(sql))
        # ensure_stables calls DESCRIBE recursively. It belongs to the current
        # initialization budget, not a second independent historical-query slot.
        if self._init_task is asyncio.current_task():
            return self._parse_rows(await self.aexecute(sql))
        if not str(self._config.get('url') or '').strip():
            raise TDengineConnectionError("TDengine 未配置（TDENGINE_URL 为空），无法执行查询")
        with self._lock:
            cooling = time.monotonic() < self._history_cooldown_until
        if cooling or not self._history_slots.acquire(blocking=False):
            raise TDengineHistoryBusyError("TDengine 历史查询繁忙，请稍后重试")
        token = _REQUEST_PROFILE.set("history")
        try:
            try:
                async with asyncio.timeout(HISTORY_QUERY_TOTAL_SECONDS):
                    return self._parse_rows(await self.aexecute(sql))
            except TDengineConnectionError as exc:
                # A connection timeout is a real outage. A timeout after TCP
                # connection might instead be an expensive SQL query.
                cause = exc.__cause__ or exc.__context__
                if isinstance(cause, asyncio.TimeoutError) and not isinstance(cause, aiohttp.ConnectionTimeoutError):
                    await self._classify_history_timeout(exc)
                raise
            except asyncio.TimeoutError as exc:
                await self._classify_history_timeout(exc)
                raise
        finally:
            _REQUEST_PROFILE.reset(token)
            self._history_slots.release()

    async def _classify_history_timeout(self, exc: BaseException) -> None:
        """Probe connectivity once per cooldown rather than misclassifying slow SQL."""
        with self._lock:
            now = time.monotonic()
            if now < self._history_cooldown_until:
                raise TDengineHistoryTimeoutError("TDengine 历史查询超时") from exc
            self._history_cooldown_until = now + HISTORY_COOLDOWN_SECONDS
        if not self._history_probe_lock.acquire(blocking=False):
            raise TDengineHistoryTimeoutError("TDengine 历史查询超时") from exc
        token = _REQUEST_PROFILE.set("probe")
        try:
            try:
                async with asyncio.timeout(HISTORY_PROBE_SECONDS):
                    body = await self._raw_aexecute("SELECT SERVER_VERSION()")
                reachable = bool(self._parse_rows(body))
            except asyncio.CancelledError:
                raise
            except Exception:
                reachable = False
            if not reachable:
                raise TDengineConnectionError("TDengine 历史查询及连接探测均超时") from exc
            raise TDengineHistoryTimeoutError("TDengine 历史查询超时") from exc
        finally:
            _REQUEST_PROFILE.reset(token)
            self._history_probe_lock.release()

    async def ainsert(self, sql: str) -> bool:
        """执行写入语句。

        Args:
            sql: 待执行的 INSERT SQL。

        Returns:
            bool: 写入成功为 True；仅 **纯 SQL 错误**（语法/约束）返回 False。

        Raises:
            TDengineConnectionError: 连接失败或请求超时——这类失败必须上抛，
                让调用方标记降级并补写主库。若在此吞成 False，数据会静默丢失。
        """
        try:
            body = await self.aexecute(sql)
            return self._is_insert_success(body)
        except TDengineConnectionError:
            raise
        except TDengineQueryError as e:
            Log.error(f"TDengine insert error: {e}")
            return False

    async def close_for_current_loop(self) -> None:
        """关闭绑定在当前临时事件循环上的 aiohttp 会话，避免同步视图循环退出后泄漏告警。"""
        current_loop = asyncio.get_running_loop()
        session: Optional[aiohttp.ClientSession] = None
        with self._lock:
            if (
                self._async_session is not None
                and self._async_session_loop is current_loop
                and self._active_requests == 0
            ):
                session = self._async_session
                self._async_session = None
                self._async_session_loop = None
        if session is not None and not session.closed:
            await session.close()

    async def _run_and_close_session(self, coro):
        """运行协程并在结束前关闭当前临时事件循环绑定的会话。

        Args:
            coro: 待执行的协程对象。

        Returns:
            协程的返回值。
        """
        try:
            return await coro
        finally:
            await self.close_for_current_loop()

    # 同步方法全部委托给异步实现，避免 urllib 与 aiohttp 两套代码各自维护
    def execute(self, sql: str) -> dict:
        """同步执行 SQL：委托至 aexecute，并在临时事件循环退出前清理会话。

        Args:
            sql: 待执行的 SQL 语句。

        Returns:
            已解析的 TDengine REST 响应 JSON。
        """
        return async_to_sync(self._run_and_close_session)(self.aexecute(sql))

    def query(self, sql: str) -> list[dict]:
        """同步执行查询：委托至 aquery，并在临时事件循环退出前清理会话。

        Args:
            sql: 待执行的查询 SQL。

        Returns:
            查询结果行字典列表。
        """
        return async_to_sync(self._run_and_close_session)(self.aquery(sql))

    def insert(self, sql: str) -> bool:
        """同步执行写入：委托至 ainsert，并在临时事件循环退出前清理会话。

        Args:
            sql: 待执行的 INSERT SQL。

        Returns:
            写入成功返回 True；纯 SQL 错误返回 False。
        """
        return async_to_sync(self._run_and_close_session)(self.ainsert(sql))

    async def health_check(self) -> bool:
        """探测 TDengine 服务端是否可用。

        Returns:
            能正常返回服务版本时为 True，否则为 False。
        """
        if not self._history_probe_lock.acquire(blocking=False):
            return False
        token = _REQUEST_PROFILE.set("probe")
        try:
            if not str(self._config.get('url') or '').strip():
                return False
            async with asyncio.timeout(HISTORY_PROBE_SECONDS):
                result = await self.aquery("SELECT SERVER_VERSION()")
            return len(result) > 0
        except Exception:
            return False
        finally:
            _REQUEST_PROFILE.reset(token)
            self._history_probe_lock.release()

    async def close(self):
        """加锁关闭当前持有的异步 HTTP 会话。"""
        # 关闭会话同样加锁，避免正在进行的请求拿到已关闭的会话
        async with self._get_async_lock():
            session = self._async_session
            self._async_session = None
            self._async_session_loop = None
        if session and not session.closed:
            await session.close()


tdengine_client = TDengineClient()

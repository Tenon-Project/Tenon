"""训练输出有界流式重组与字面量关键词检索。

严格遵循：
- 按 (execution_id, stream) 独立维护解码状态，不跨流、不跨换行、不跨 gap 拼接。
- 跨帧 CRLF 只换行一次；单独 CR 产生同组刷新记录（refresh_index 递增）。
- 支持 ANSI SGR 剥离，保留可见正文与 UTF-16 高亮范围映射（display_ranges）。
- match_start / match_end / line_start 为受保护正文的绝对 UTF-8 字节偏移。
"""
from __future__ import annotations

from array import array
from dataclasses import dataclass

import regex
import re
from typing import Callable, Iterable
from time import monotonic

from src.apps.core.business_logs.contracts import LogEventV1, SearchHit

_ANSI_CSI_RE = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(rb"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def strip_ansi_bytes(data: bytes) -> bytes:
    """移除 ANSI CSI/OSC 控制序列，保留可见字节、CR、LF、TAB 与退格。"""
    cleaned = _ANSI_OSC_RE.sub(b"", data)
    return _ANSI_CSI_RE.sub(b"", cleaned)


# Control bytes are not display coordinates. Keep source byte positions through
# escape stripping, UTF-8 decoding and terminal cursor overwrites.
_BREAK = re.compile(rb"[\r\n]")
_CONTROLS = re.compile(_ANSI_OSC_RE.pattern + b"|" + _ANSI_CSI_RE.pattern + rb"|[\x00-\x07\x0b\x0c\x0e-\x1f\x7f]")


class _VisibleLine:
    def __init__(self, raw: bytes):
        if raw.isascii() and b"\b" not in raw and not _CONTROLS.search(raw):
            self.text = raw.decode("ascii")
            self._source = range(len(raw))
            self._char_bytes = range(len(raw) + 1)
            self._positions = None
            return
        data = bytearray()
        source = array("I")
        start = 0
        for match in _CONTROLS.finditer(raw):
            data.extend(raw[start:match.start()])
            source.extend(range(start, match.start()))
            start = match.end()
        data.extend(raw[start:])
        source.extend(range(start, len(raw)))
        decoded = data.decode("utf-8", errors="surrogateescape")
        char_bytes = array("I", [0])
        for char in decoded:
            char_bytes.append(char_bytes[-1] + len(char.encode("utf-8", errors="surrogateescape")))
        positions = None
        if "\b" in decoded:
            cursor = 0
            lo, hi = array("I"), array("I")
            for match in regex.finditer(r"\X", decoded):
                if match.group() == "\b":
                    cursor = max(0, cursor - 1)
                    continue
                if cursor == len(lo):
                    lo.append(match.start())
                    hi.append(match.end())
                else:
                    lo[cursor], hi[cursor] = match.span()
                cursor += 1
            positions = array("I", (k for a, b in zip(lo, hi) for k in range(a, b)))
            decoded = "".join(decoded[a:b] for a, b in zip(lo, hi))
        self.text = re.sub(r"[\udc80-\udcff]", "\ufffd", decoded)
        self._source, self._char_bytes, self._positions = source, char_bytes, positions

    def _original(self, i):
        return self._positions[i] if self._positions is not None else i

    def raw_range(self, start, end):
        ids = self._positions[start:end] if self._positions is not None else None
        first, last = (min(ids), max(ids)) if ids is not None else (start, end-1)
        return self._source[self._char_bytes[first]], self._source[self._char_bytes[last+1]-1] + 1

    def context_window(self, anchor=None):
        if not self.text:
            return "", 0, False
        if anchor is None:
            index = 0
        elif self._positions is not None:
            index = min(range(len(self.text)), key=lambda i: abs(self.raw_range(i,i+1)[0] - anchor))
        else:
            from bisect import bisect_right
            slot = max(0, bisect_right(self._source, anchor) - 1)
            index = max(0, bisect_right(self._char_bytes, slot) - 1)
        text, _, _, start, continued = self.display_window(index, index + 1)
        return text, start, continued

    def display_window(self, start, end):
        a, b = max(0, start-256), min(len(self.text), end+256)
        sample = self.text[a:b]
        unit = lambda value: len(value.encode("utf-16-le")) // 2
        segment_start = self._source[self._char_bytes[self._original(a)]]
        return sample, unit(self.text[a:start]), unit(self.text[a:end]), segment_start, a > 0 or b < len(self.text)


@dataclass
class _LogicalLine:
    """单条逻辑行或单次 CR 进度刷新快照。"""

    execution_id: str
    stream: str
    line_start: int
    raw_bytes: bytes
    seq_start: int
    seq_end: int
    refresh_index: int


def stream_event_end(event: LogEventV1) -> int:
    size = event.attrs.get("gap_size") if event.record_type == "gap" else None
    return (event.stored_offset or 0) + (size if type(size) is int and size > 0 else event.byte_len)


class _StreamAssembler:
    """单流增量重组器：处理跨帧 CRLF、CR 刷新与 gap 状态重置。"""

    def __init__(self, execution_id: str, stream: str) -> None:
        self.execution_id = execution_id
        self.stream = stream
        self._buf = bytearray()
        self._line_start = 0
        self._seq_start: int | None = None
        self._seq_end = 0
        self._refresh_index = 0
        self._pending_cr = False
        self._pending_cr_seq = 0
        self._pending_cr_offset = 0

    def reset_for_gap(self, next_offset: int | None = None) -> list[_LogicalLine]:
        """遇到缺口时冲洗未结束半行并重置拼接状态。"""
        emitted = self._flush_current()
        self._pending_cr = False
        self._refresh_index = 0
        if next_offset is not None:
            self._line_start = next_offset
        return emitted

    def feed(self, event: LogEventV1) -> list[_LogicalLine]:
        if event.record_type == "gap":
            next_off = stream_event_end(event)
            return self.reset_for_gap(next_off)
        if event.record_type == "end":
            return self._flush_current()

        seq = event.seq if event.seq is not None else 0
        base_offset = event.stored_offset if event.stored_offset is not None else self._line_start + len(self._buf)
        data = event.body
        emitted: list[_LogicalLine] = []
        idx = 0
        n = len(data)
        while idx < n:
            byte = data[idx]
            cur_abs = base_offset + idx
            if self._pending_cr:
                self._pending_cr = False
                if byte == 0x0A:  # 跨帧 CRLF：只换一次行
                    line = self._pop_line()
                    if line is not None:
                        emitted.append(line)
                    self._refresh_index = 0
                    self._line_start = cur_abs + 1
                    idx += 1
                    continue
                # 单独 CR：刷新组内计数递增
                line = self._pop_line()
                if line is not None:
                    emitted.append(line)
                self._refresh_index += 1
                self._line_start = self._pending_cr_offset + 1
                # 继续处理当前字节

            if self._seq_start is None:
                self._seq_start = seq
                self._seq_end = seq
                self._line_start = cur_abs
            if byte == 0x0D:  # '\r'
                self._pending_cr = True
                self._pending_cr_seq = seq
                self._pending_cr_offset = cur_abs
                idx += 1
                continue
            if byte == 0x0A:  # '\n'
                line = self._pop_line()
                if line is not None:
                    emitted.append(line)
                self._refresh_index = 0
                self._line_start = cur_abs + 1
                idx += 1
                continue

            self._seq_end = seq
            # Append whole ordinary runs instead of looping in Python per byte.
            br = _BREAK.search(data, idx + 1)
            end = br.start() if br is not None else n
            self._buf.extend(data[idx:end])
            idx = end
        return emitted

    def finish(self) -> list[_LogicalLine]:
        """流结束后冲刷末尾未换行残留。"""
        self._pending_cr = False
        return self._flush_current()

    def _pop_line(self) -> _LogicalLine | None:
        if self._seq_start is None:
            return None
        line = _LogicalLine(
            execution_id=self.execution_id,
            stream=self.stream,
            line_start=self._line_start,
            raw_bytes=bytes(self._buf),
            seq_start=self._seq_start,
            seq_end=self._seq_end,
            refresh_index=self._refresh_index,
        )
        self._buf.clear()
        self._seq_start = None
        return line

    def _flush_current(self) -> list[_LogicalLine]:
        line = self._pop_line()
        return [line] if line is not None else []


def reassemble_lines(events: Iterable[LogEventV1]) -> list[_LogicalLine]:
    """把同一执行（可混合双流）的事件按 seq、stored_offset 重组为各流逻辑行。"""
    sorted_events = sorted(events, key=lambda ev: ev.sort_key_output())
    assemblers: dict[tuple[str, str], _StreamAssembler] = {}
    lines: list[_LogicalLine] = []
    for ev in sorted_events:
        exec_id = ev.execution_id or ""
        stream = ev.stream or "stdout"
        key = (exec_id, stream)
        assembler = assemblers.get(key)
        if assembler is None:
            assembler = _StreamAssembler(exec_id, stream)
            assemblers[key] = assembler
        lines.extend(assembler.feed(ev))
    for assembler in assemblers.values():
        lines.extend(assembler.finish())
    lines.sort(key=lambda item: (item.seq_start, item.line_start, item.refresh_index, item.stream))
    return lines


def search_events_literal(
    events: Iterable[LogEventV1],
    keyword: str,
    *,
    stream: str | None = None,
    limit: int = 100,
    max_scanned_bytes: int = 64 * 1024 * 1024,
    deadline: float | None = None,
    on_budget_exhausted: Callable[[], None] | None = None,
) -> tuple[list[SearchHit], int, bool]:
    """对有序事件流执行跨帧字面量关键词检索。

    Returns:
        ``(hits, scanned_bytes, truncated)``
    """
    if not keyword:
        return [], 0, False
    needle_bytes = keyword.encode("utf-8")
    scanned_bytes = 0
    truncated = False

    def lines():
        nonlocal scanned_bytes, truncated
        assemblers = {}
        ends = {}
        for event in events:
            if stream is not None and event.stream != stream:
                continue
            if scanned_bytes + event.byte_len > max_scanned_bytes or deadline is not None and monotonic() >= deadline:
                if on_budget_exhausted is not None:
                    on_budget_exhausted()
                truncated = True
                return
            scanned_bytes += event.byte_len
            key = (event.execution_id or "", event.stream or "stdout")
            if key not in assemblers:
                assemblers[key] = _StreamAssembler(*key)
            if key in ends and event.stored_offset is not None and ends[key] != event.stored_offset:
                truncated = True
                yield from assemblers[key].reset_for_gap(event.stored_offset)
            if event.stored_offset is not None:
                ends[key] = stream_event_end(event)
            if event.record_type == "gap":
                truncated = True
            yield from assemblers[key].feed(event)
        for assembler in assemblers.values():
            yield from assembler.finish()

    hits: list[SearchHit] = []
    for line in lines():
        raw = line.raw_bytes
        # Ordinary lines dominate bulk scans. Do not build an index if the
        # literal is absent and no escape or cursor movement can join it.
        if needle_bytes not in raw and not _CONTROLS.search(raw) and b"\b" not in raw and b"\xef\xbf\xbd" not in needle_bytes:
            continue
        visible = _VisibleLine(raw)
        start = 0
        while len(hits) < limit:
            pos = visible.text.find(keyword, start)
            if pos < 0:
                break
            end = pos + len(keyword)
            a, b = visible.raw_range(pos, end)
            sample, u, v, segment, continued = visible.display_window(pos, end)
            hits.append(SearchHit(
                execution_id=line.execution_id, stream=line.stream, seq_start=str(line.seq_start),
                seq_end=str(line.seq_end), line_start=str(line.line_start), match_start=str(line.line_start+a),
                match_end=str(line.line_start+b), text=sample, refresh_index=line.refresh_index,
                display_ranges=((u, v),), segment_start=str(line.line_start+segment), continued=continued,
            ))
            start = end
        if len(hits) >= limit:
            truncated = True
            break
    return hits, scanned_bytes, truncated

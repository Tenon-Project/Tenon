"""Secure node-scoped terminal recording access."""
from __future__ import annotations

import os
import re
import stat
from django.apps import apps

UUID_RE=re.compile(r"^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$")
MAX_CAST_CHUNK=64*1024
MAX_CAST_LINE=6*1024*1024+4096


def open_local_recording(node_uuid: str, session_uuid: str, *, legacy: bool=True):
    """Open a real regular recording with no symlink following at either level."""
    if not UUID_RE.fullmatch(node_uuid) or not UUID_RE.fullmatch(session_uuid):
        raise PermissionError("invalid terminal recording identity")
    no_follow=getattr(os,"O_NOFOLLOW",None)
    if no_follow is None:
        raise PermissionError("secure recording access unavailable")
    flags=os.O_RDONLY|getattr(os,"O_DIRECTORY",0)|no_follow
    base=apps.get_app_config("node_manager").terminal_record_save_dir
    try:
        base_fd=os.open(base,flags)
    except FileNotFoundError:
        return None
    try:
        try:node_fd=os.open(node_uuid,flags,dir_fd=base_fd)
        except FileNotFoundError:return None
    finally:os.close(base_fd)
    try:
        for suffix in (".cast",".txt") if legacy else (".cast",):
            try:
                fd=os.open(session_uuid+suffix,os.O_RDONLY|no_follow|getattr(os,"O_NONBLOCK",0),dir_fd=node_fd)
            except FileNotFoundError:
                continue
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise PermissionError("terminal recording is not a regular file")
                file=os.fdopen(fd,"rb")
            except BaseException:
                os.close(fd)
                raise
            return file
        return None
    finally:os.close(node_fd)


def read_cast_chunk(node_uuid: str, session_uuid: str, offset: int):
    """Read a bounded complete-line suffix; never advance across a partial write."""
    if type(offset) is not int or not 0<=offset<=2**53-1:
        raise ValueError("invalid recording offset")
    handle=open_local_recording(node_uuid,session_uuid,legacy=False)
    if handle is None:
        return None
    with handle:
        size=os.fstat(handle.fileno()).st_size
        if offset>size:
            raise ValueError("recording size regressed")
        if offset:
            handle.seek(offset-1)
            if handle.read(1)!=b"\n":
                raise ValueError("offset is not a complete recording line")
        handle.seek(offset)
        data=handle.read(MAX_CAST_CHUNK)
        end=data.rfind(b"\n")+1
        if not end and data and size-offset>MAX_CAST_CHUNK:
            # A single large cast line is permitted by the WebSocket frame
            # bound. Do not split it across independently resumed offsets.
            handle.seek(offset)
            data=handle.readline(MAX_CAST_LINE+1)
            if len(data)>MAX_CAST_LINE:
                raise ValueError("recording line exceeds limit")
            end=len(data) if data.endswith(b"\n") else 0
        if not end:
            return {"offset":offset,"next_offset":offset,"lines":"","eof":size==offset}
        return {"offset":offset,"next_offset":offset+end,"lines":data[:end].decode("utf-8",errors="replace"),
                "eof":offset+end>=size}


def session_status(record) -> str:
    if record.ended_at or record.close_audit_written_at or record.close_event_dispatched_at:
        return "closed"
    return "active" if record.opened_at else "unknown"

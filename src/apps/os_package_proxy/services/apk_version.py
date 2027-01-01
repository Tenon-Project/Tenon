"""APK version precedence. Represent the grammar as tokens, never shell out."""
import re
from functools import lru_cache
from itertools import zip_longest
_SUFFIX=("alpha","beta","pre","rc","","cvs","svn","git","hg","p")
_VER=re.compile(r"([0-9]+)((?:\.[0-9]+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*)(?:~([a-f0-9]+))?(?:-r([0-9]+))?\Z",re.ASCII)
@lru_cache(maxsize=2048)
def tokens(value):
    if not isinstance(value,str) or len(value)>255 or not (m:=_VER.fullmatch(value)):raise ValueError("APK 版本号非法")
    start,dots,letter,suffixes,commit,revision=m.groups()
    items=[(0,int(start))]
    for n in dots.split(".")[1:]:items.append((1,n))
    if letter:items.append((2,letter))
    for s,n in re.findall(r"_([a-z]+)([0-9]*)",suffixes):
        items.append((3,_SUFFIX.index(s)))
        if n:items.append((4,int(n)))
    if commit:items.append((5,commit))
    if revision is not None:items.append((6,int(revision)))
    return tuple(items)

def compare(a,b,*,prefix=False):
    for (x,xv),(y,yv) in zip_longest(tokens(a),tokens(b),fillvalue=(7,None)):
        if x!=y:
            if prefix and y==7:return 0
            if x==3 and xv<4:return -1
            if y==3 and yv<4:return 1
            return 1 if x<y else -1
        if x==1 and not (xv.startswith("0") or yv.startswith("0")):xv=int(xv);yv=int(yv)
        if xv!=yv:return 1 if xv>yv else -1
    return 0
